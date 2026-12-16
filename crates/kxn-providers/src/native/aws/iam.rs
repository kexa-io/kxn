//! IAM, entirely through the IAM Query API: account-level reports (credential
//! report, account summary, password policy, virtual MFA devices, server
//! certificates), and users, groups, roles and policies from
//! `GetAccountAuthorizationDetails`, completed per user with the console
//! password, MFA devices and access keys, and with the documents of the
//! AWS-managed policies attached in the account.

use super::policy::{
    account_id_from_arn, allows, allows_decrypt_on_all_kms_keys, allows_full_service,
    grants_full_admin, has_wildcard_resource, is_allow, policy_document,
    privilege_escalation_paths, service_wildcard_actions, statements, string_list,
    twelve_digit_account,
};
use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_iam_account_password_policy", |p, o| {
        Box::pin(p.gather_password_policy(o))
    }),
    AwsObject::native("aws_iam_account", |p, _| Box::pin(p.gather_account())),
    AwsObject::native("aws_iam_account_summary", |p, _| {
        Box::pin(p.gather_account_summary())
    }),
    AwsObject::native("aws_iam_credential_report", |p, _| {
        Box::pin(p.gather_credential_report())
    }),
    AwsObject::native("aws_iam_group", |p, _| Box::pin(p.gather_groups())),
    AwsObject::native("aws_iam_inline_policy", |p, _| {
        Box::pin(p.gather_inline_policies())
    }),
    AwsObject::native("aws_iam_policy", |p, _| {
        Box::pin(p.gather_managed_policies())
    }),
    AwsObject::native("aws_iam_role", |p, o| Box::pin(p.gather_roles(o))),
    AwsObject::native("aws_iam_server_certificate", |p, _| {
        Box::pin(p.gather_server_certificates())
    }),
    AwsObject::native("aws_iam_support_role", |p, _| {
        Box::pin(p.gather_support_role())
    }),
    AwsObject::native("aws_iam_user", |p, _| Box::pin(p.gather_user_details())),
    AwsObject::native("aws_iam_users", |p, _| {
        Box::pin(p.gather_iam_users_object())
    }),
    AwsObject::native("aws_iam_virtual_mfa_devices", |p, _| {
        Box::pin(p.gather_virtual_mfa_devices())
    }),
    AwsObject::native("iam_account_password_policy", |p, o| {
        Box::pin(p.gather_password_policy(o))
    }),
    AwsObject::native("iam_role", |p, o| Box::pin(p.gather_roles(o))),
    AwsObject::native("iam_user", |p, _| Box::pin(p.gather_users())),
];

const IAM_API_VERSION: &str = "2010-05-08";

/// IAM is a global endpoint; in the `aws` partition its signing region is always
/// us-east-1 regardless of where the scan runs. `aws-cn` and `aws-us-gov` use
/// different endpoints and are not handled.
const IAM: Service = Service {
    env_id: "IAM",
    signing_name: "iam",
    host: Host::Global {
        host: "iam.amazonaws.com",
        signing_region: "us-east-1",
    },
};

const ADMINISTRATOR_ACCESS_ARN: &str = "arn:aws:iam::aws:policy/AdministratorAccess";
const SUPPORT_ACCESS_ARN: &str = "arn:aws:iam::aws:policy/AWSSupportAccess";
const CLOUDSHELL_FULL_ACCESS_ARN: &str = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess";

/// The single account-level `aws_iam_users` object: `iam_user_count` is a
/// scalar on it and `users` is the array the `NOT_ANY` conditions walk.
fn iam_users_object(users: &[Value]) -> Value {
    let normalized: Vec<Value> = users
        .iter()
        .filter_map(|u| {
            let props = u.get("Properties")?;
            let name = props
                .get("UserName")
                .and_then(|v| v.as_str())
                .or_else(|| u.get("Identifier").and_then(|v| v.as_str()))?;
            Some(json!({
                "name": name,
                "inline_policies_count": inline_policy_count(props),
                // Absent means no boundary is attached — CloudFormation omits
                // `PermissionsBoundary` rather than sending null, and the rule
                // tests for exactly this empty string.
                "permissions_boundary": props
                    .get("PermissionsBoundary")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default(),
            }))
        })
        .collect();

    json!({ "iam_user_count": normalized.len(), "users": normalized })
}

/// One `iam_user` object per IAM user, merging the credential report with the
/// inline-policy counts and the account password policy.
fn user_objects(
    report: &[CredentialRow],
    inline_counts: &HashMap<String, u64>,
    max_password_age: Option<u64>,
    now: DateTime<Utc>,
) -> Vec<Value> {
    let mut out = Vec::new();
    for row in report {
        // The `<root_account>` row is deliberately skipped. The report states
        // root's `password_enabled` as `not_supported`, so `has_console_access`
        // cannot be answered for it, and the CIS 1.4 control it would serve is
        // answered properly by `aws_iam_account_summary`.
        if row.is_root {
            continue;
        }
        // Every user in the report must also be in the IAM user listing; if it
        // is not, the listing was partial and `inline_policies_count` would be
        // invented as 0 — which reads as compliant.
        let Some(inline) = inline_counts.get(&row.user) else {
            tracing::warn!(
                user = %row.user,
                "AWS: user is in the credential report but not in the IAM user listing; skipped"
            );
            continue;
        };

        let mut obj = Map::new();
        obj.insert("name".into(), json!(row.user));
        obj.insert("arn".into(), json!(row.arn));
        obj.insert("has_access_key".into(), json!(row.has_active_access_key()));
        obj.insert("has_console_access".into(), json!(row.password_enabled));
        obj.insert("mfa_active".into(), json!(row.mfa_active));
        obj.insert("inline_policies_count".into(), json!(inline));
        // The report's only rotation signal is `access_key_N_last_rotated`,
        // which for a never-rotated key is its creation date — so the key's age
        // and the time since its last rotation are the same number here.
        let age = row.oldest_active_key_age_days(now);
        obj.insert("access_key_age_days".into(), json!(age));
        obj.insert("access_key_last_rotated_days".into(), json!(age));
        // Left out when the policy does not expire passwords; see
        // `normalize_password_policy` for why no number is invented.
        if let Some(max_age) = max_password_age {
            obj.insert("password_max_age_days".into(), json!(max_age));
        }
        out.push(Value::Object(obj));
    }
    out
}

/// The single `aws_iam_credential_report` object.
fn credential_report_object(
    report: &[CredentialRow],
    now: DateTime<Utc>,
) -> Result<Value, ProviderError> {
    // Every credential report contains the root row. Its absence means the
    // report was truncated or malformed, and a report without root cannot
    // answer CIS 1.7 at all.
    let root = report.iter().find(|r| r.is_root).ok_or_else(|| {
        ProviderError::Api("IAM credential report has no <root_account> row".to_string())
    })?;
    let root_last_used_days = root.root_last_used_days(now).ok_or_else(|| {
        ProviderError::Api(
            "IAM credential report gives root neither a last-use nor a creation date".to_string(),
        )
    })?;

    let users: Vec<Value> = report
        .iter()
        .filter(|r| !r.is_root)
        .map(|r| {
            json!({
                "name": r.user,
                "active_access_keys": r.active_access_keys(),
                "access_key_age_days": r.oldest_active_key_age_days(now),
                "access_key_last_used_days": r.stalest_active_key_unused_days(now),
                "console_no_mfa": r.password_enabled && !r.mfa_active,
            })
        })
        .collect();

    Ok(json!({ "root_last_used_days": root_last_used_days, "users": users }))
}

/// Managed policy documents by ARN: every customer-managed policy and every
/// AWS-managed policy attached somewhere in the account.
type PolicyDocs = HashMap<String, Value>;

/// True when this entity's own policies (inline and attached) grant `*:*`.
/// `AdministratorAccess` is recognised by ARN even when its document was not
/// read.
fn entity_grants_admin(props: &Value, docs: &PolicyDocs) -> bool {
    inline_policies(props).iter().any(grants_full_admin)
        || managed_policy_arns(Some(props)).iter().any(|arn| {
            *arn == ADMINISTRATOR_ACCESS_ARN || docs.get(*arn).is_some_and(grants_full_admin)
        })
}

fn entity_has_managed_policy(props: &Value, arn: &str) -> bool {
    managed_policy_arns(Some(props)).contains(&arn)
}

fn normalize_role(object: &str, p: &Value, docs: &PolicyDocs, now: DateTime<Utc>) -> Option<Value> {
    let arn = p.get("Arn").and_then(|v| v.as_str())?;
    let trust = policy_document(p.get("AssumeRolePolicyDocument")?)?;
    let own_account = account_id_from_arn(arn)?;
    let has_admin = entity_grants_admin(p, docs);

    match object {
        "aws_iam_role" => {
            let service_linked = p
                .get("Path")
                .and_then(|v| v.as_str())
                .is_some_and(|path| path.starts_with("/aws-service-role/"));
            let mut obj = Map::new();
            obj.insert(
                "name".into(),
                p.get("RoleName").cloned().unwrap_or(Value::Null),
            );
            obj.insert("arn".into(), json!(arn));
            obj.insert(
                "has_star_principal".into(),
                json!(trust_has_star_principal(&trust)),
            );
            obj.insert(
                "cross_account_without_external_id".into(),
                json!(trust_is_cross_account_without_external_id(
                    &trust,
                    &own_account
                )),
            );
            obj.insert("is_service_linked".into(), json!(service_linked));
            obj.insert("has_admin_policy".into(), json!(has_admin));
            obj.insert(
                "service_trust_without_source_condition".into(),
                json!(trust_lets_a_service_in_without_source_condition(&trust)),
            );
            obj.insert(
                "has_cloudshell_full_access".into(),
                json!(entity_has_managed_policy(p, CLOUDSHELL_FULL_ACCESS_ARN)),
            );
            // IAM states the last use when there was one in its tracking
            // window; a role it has never seen used has been unused since it
            // was created, which is the creation date IAM also states.
            let last_activity = p
                .get("RoleLastUsed")
                .and_then(|v| v.as_str())
                .and_then(parse_aws_timestamp)
                .or_else(|| {
                    p.get("CreateDate")
                        .and_then(|v| v.as_str())
                        .and_then(parse_aws_timestamp)
                });
            if let Some(at) = last_activity {
                obj.insert("unused_days".into(), json!(days_between(at, now)));
            }
            Some(Value::Object(obj))
        }
        "iam_role" => Some(json!({
            "name": p.get("RoleName").cloned().unwrap_or(Value::Null),
            "arn": arn,
            "has_admin_policy": has_admin,
        })),
        _ => None,
    }
}

/// Password policy → the two object shapes that read it.
///
/// `MaxPasswordAge` and `PasswordReusePrevention` are returned by IAM **only
/// when they are set**. They are left out rather than zeroed:
///
/// * a missing `password_reuse_prevention` fails `SUP_OR_EQUAL 24`, which is
///   the correct verdict for a policy that has none;
/// * a missing `max_password_age` makes `INF_OR_EQUAL 90` pass, so a
///   never-expire policy is *not* flagged. That is a false negative, and it is
///   a limitation of the rule rather than of this data: `aws-cis-1.11` reads a
///   scalar age and has no way to express "passwords never expire". The fix
///   belongs in the rule (it should also require `expire_passwords == true`),
///   not in a number invented here.
fn normalize_password_policy(object: &str, p: &Value) -> Option<Value> {
    let min_length = as_u64(p.get("MinimumPasswordLength")?)?;
    let mut obj = Map::new();
    obj.insert("minimum_password_length".into(), json!(min_length));
    if let Some(reuse) = p.get("PasswordReusePrevention").and_then(as_u64) {
        obj.insert("password_reuse_prevention".into(), json!(reuse));
    }

    if object == "iam_account_password_policy" {
        // These four are always in the response when a policy exists.
        for (aws_name, rule_name) in [
            ("RequireUppercaseCharacters", "require_uppercase_characters"),
            ("RequireLowercaseCharacters", "require_lowercase_characters"),
            ("RequireNumbers", "require_numbers"),
            ("RequireSymbols", "require_symbols"),
        ] {
            obj.insert(rule_name.into(), json!(as_bool(p.get(aws_name)?)?));
        }
        if let Some(max_age) = p.get("MaxPasswordAge").and_then(as_u64) {
            obj.insert("max_password_age".into(), json!(max_age));
        }
        // Not read by any rule today, but it is the field that actually answers
        // "do passwords expire?" and it costs nothing to carry.
        if let Some(expire) = p.get("ExpirePasswords").and_then(as_bool) {
            obj.insert("expire_passwords".into(), json!(expire));
        }
    }

    Some(Value::Object(obj))
}

fn trust_has_star_principal(doc: &Value) -> bool {
    statements(doc).iter().any(|stmt| {
        if !is_allow(stmt) {
            return false;
        }
        match stmt.get("Principal") {
            Some(Value::String(s)) => s == "*",
            Some(p @ Value::Object(_)) => string_list(p.get("AWS")).contains(&"*"),
            _ => false,
        }
    })
}

/// A trust policy that lets another account assume the role without pinning an
/// external id (or an organization) is the classic confused-deputy setup.
fn trust_is_cross_account_without_external_id(doc: &Value, own_account: &str) -> bool {
    statements(doc).iter().any(|stmt| {
        if !is_allow(stmt) {
            return false;
        }
        let principals = match stmt.get("Principal") {
            Some(p @ Value::Object(_)) => string_list(p.get("AWS")),
            _ => return false,
        };
        let cross_account = principals.iter().any(|p| {
            // A bare "*" is the star-principal case, reported by its own field.
            *p != "*"
                && account_id_from_arn(p)
                    .or_else(|| twelve_digit_account(p))
                    .is_some_and(|acct| acct != own_account)
        });
        if !cross_account {
            return false;
        }
        !condition_pins_caller(stmt.get("Condition"))
    })
}

/// True when the statement's Condition block constrains *who* may assume, by
/// external id or by organization.
fn condition_pins_caller(condition: Option<&Value>) -> bool {
    let Some(Value::Object(operators)) = condition else {
        return false;
    };
    operators.values().any(|keys| match keys {
        Value::Object(map) => map.keys().any(|k| {
            let k = k.to_ascii_lowercase();
            k == "sts:externalid" || k == "aws:principalorgid" || k == "aws:principalorgpaths"
        }),
        _ => false,
    })
}

/// Services that assume a role as the workload's own identity (an instance
/// profile, a function or task execution role) rather than on behalf of a
/// caller, where no other account can steer them: the confused-deputy
/// conditions do not apply to them.
const EXECUTION_ROLE_SERVICES: &[&str] = &[
    "ec2.amazonaws.com",
    "lambda.amazonaws.com",
    "edgelambda.amazonaws.com",
    "ecs-tasks.amazonaws.com",
    "eks.amazonaws.com",
    "eks-fargate-pods.amazonaws.com",
    "pods.eks.amazonaws.com",
];

/// A trust policy that lets an AWS service assume the role on behalf of any
/// account: no `aws:SourceAccount`, `aws:SourceArn`, `aws:SourceOrgID` or
/// `aws:SourceOrgPaths` condition (the cross-service confused deputy, see
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html).
fn trust_lets_a_service_in_without_source_condition(doc: &Value) -> bool {
    statements(doc).iter().any(|stmt| {
        if !is_allow(stmt) {
            return false;
        }
        let services: Vec<&str> = match stmt.get("Principal") {
            Some(p @ Value::Object(_)) => string_list(p.get("Service"))
                .into_iter()
                .filter(|s| !EXECUTION_ROLE_SERVICES.contains(s))
                .collect(),
            _ => return false,
        };
        if services.is_empty() {
            return false;
        }
        let Some(Value::Object(operators)) = stmt.get("Condition") else {
            return true;
        };
        !operators.values().any(|keys| match keys {
            Value::Object(map) => map.keys().any(|k| {
                matches!(
                    k.to_ascii_lowercase().as_str(),
                    "aws:sourceaccount"
                        | "aws:sourcearn"
                        | "aws:sourceorgid"
                        | "aws:sourceorgpaths"
                )
            }),
            _ => false,
        })
    })
}

/// CloudFormation omits `ManagedPolicyArns` when nothing is attached.
fn managed_policy_arns(props: Option<&Value>) -> Vec<&str> {
    string_list(props.and_then(|p| p.get("ManagedPolicyArns")))
}

/// `Policies: [{PolicyName, PolicyDocument}]` — CloudFormation's inline policies.
fn inline_policies(props: &Value) -> Vec<Value> {
    props
        .get("Policies")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|entry| entry.get("PolicyDocument").and_then(policy_document))
                .collect()
        })
        .unwrap_or_default()
}

fn inline_policy_count(props: &Value) -> u64 {
    props
        .get("Policies")
        .and_then(|v| v.as_array())
        .map(|p| p.len() as u64)
        .unwrap_or(0)
}

/// One row of the IAM credential report, already interpreted.
#[derive(Debug, Clone)]
pub(crate) struct CredentialRow {
    pub user: String,
    pub arn: String,
    pub is_root: bool,
    pub password_enabled: bool,
    pub mfa_active: bool,
    pub user_creation_time: Option<DateTime<Utc>>,
    pub password_last_used: Option<DateTime<Utc>>,
    pub keys: Vec<AccessKeyRow>,
}

#[derive(Debug, Clone)]
pub(crate) struct AccessKeyRow {
    pub active: bool,
    pub last_rotated: Option<DateTime<Utc>>,
    pub last_used: Option<DateTime<Utc>>,
}

impl CredentialRow {
    fn active_keys(&self) -> impl Iterator<Item = &AccessKeyRow> {
        self.keys.iter().filter(|k| k.active)
    }

    pub(crate) fn has_active_access_key(&self) -> bool {
        self.active_keys().next().is_some()
    }

    pub(crate) fn active_access_keys(&self) -> u64 {
        self.active_keys().count() as u64
    }

    /// Age of the oldest active access key, in days. A user with no active key
    /// has no stale key, and `0` is the answer to "how old is the oldest one" —
    /// not a placeholder for an answer the report withheld.
    pub(crate) fn oldest_active_key_age_days(&self, now: DateTime<Utc>) -> i64 {
        self.active_keys()
            .filter_map(|k| k.last_rotated)
            .map(|t| days_between(t, now))
            .max()
            .unwrap_or(0)
    }

    /// Days since the most recently used active key was last used. A key that
    /// has never been used falls back to its own creation date — which is what
    /// `access_key_N_last_rotated` holds for a key that was never rotated — so
    /// "created 200 days ago, never used" reads as 200 days unused, not as 0.
    pub(crate) fn stalest_active_key_unused_days(&self, now: DateTime<Utc>) -> i64 {
        self.active_keys()
            .filter_map(|k| k.last_used.or(k.last_rotated))
            .map(|t| days_between(t, now))
            .max()
            .unwrap_or(0)
    }

    /// Days since root last did anything: the most recent of its password use
    /// and its access-key uses. When root has never been used, the report still
    /// gives its creation date, and "unused since the account was created" is a
    /// fact the report states — not a value invented to fill a gap.
    pub(crate) fn root_last_used_days(&self, now: DateTime<Utc>) -> Option<i64> {
        let latest = std::iter::once(self.password_last_used)
            .chain(self.keys.iter().map(|k| k.last_used))
            .flatten()
            .max()
            .or(self.user_creation_time)?;
        Some(days_between(latest, now))
    }
}

/// Parse the credential report CSV.
///
/// The report has a fixed header and no quoted fields, so it is split by
/// column name rather than by position — AWS has added columns over time and
/// positional parsing silently shifts everything when it does.
pub(crate) fn parse_credential_report(csv: &str) -> Vec<CredentialRow> {
    let mut lines = csv.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let columns: Vec<&str> = header.split(',').map(|c| c.trim()).collect();
    let index = |name: &str| columns.iter().position(|c| *c == name);

    let col_user = index("user");
    let col_arn = index("arn");
    let col_created = index("user_creation_time");
    let col_password = index("password_enabled");
    let col_password_used = index("password_last_used");
    let col_mfa = index("mfa_active");

    let mut rows = Vec::new();
    for line in lines {
        let fields: Vec<&str> = line.split(',').collect();
        let get = |i: Option<usize>| {
            i.and_then(|i| fields.get(i))
                .map(|s| s.trim())
                .unwrap_or("")
        };

        let user = get(col_user).to_string();
        if user.is_empty() {
            continue;
        }

        let mut keys = Vec::new();
        for n in 1..=2 {
            let active = index(&format!("access_key_{n}_active"));
            let rotated = index(&format!("access_key_{n}_last_rotated"));
            let used = index(&format!("access_key_{n}_last_used_date"));
            if active.is_none() {
                continue;
            }
            keys.push(AccessKeyRow {
                active: get(active) == "true",
                last_rotated: parse_report_timestamp(get(rotated)),
                last_used: parse_report_timestamp(get(used)),
            });
        }

        rows.push(CredentialRow {
            is_root: user == "<root_account>",
            // `password_enabled` is `not_supported` on the root row, which is
            // neither true nor false; it reads as false here and the root row is
            // excluded from the `iam_user` object for exactly that reason.
            password_enabled: get(col_password) == "true",
            mfa_active: get(col_mfa) == "true",
            user_creation_time: parse_report_timestamp(get(col_created)),
            password_last_used: parse_report_timestamp(get(col_password_used)),
            arn: get(col_arn).to_string(),
            user,
            keys,
        });
    }
    rows
}

/// The report writes `N/A`, `no_information` and `not_supported` where there is
/// no timestamp. All three mean "no date", and none of them means "today".
fn parse_report_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    match raw {
        "" | "N/A" | "not_supported" | "no_information" => None,
        other => parse_aws_timestamp(other),
    }
}

/// IAM's `SummaryMap` serializes as `<entry><key/><value/></entry>` pairs.
fn summary_map(map: &Value) -> HashMap<String, i64> {
    let entries = match map.get("entry") {
        Some(Value::Array(items)) => items.iter().collect::<Vec<_>>(),
        Some(single) => vec![single],
        None => Vec::new(),
    };
    entries
        .into_iter()
        .filter_map(|e| {
            let key = e.get("key")?.as_str()?.to_string();
            let value = e.get("value")?.as_str()?.parse::<i64>().ok()?;
            Some((key, value))
        })
        .collect()
}

impl AwsProvider {
    /// One signed IAM Query-protocol call. IAM answers XML, which
    /// [`parse_xml`] turns into the same `serde_json::Value` shape everything
    /// else in this module works with.
    async fn iam_call(
        &self,
        action: &str,
        params: &[(&str, String)],
    ) -> Result<Value, ProviderError> {
        self.query_call(&IAM, IAM_API_VERSION, action, params).await
    }

    /// The account password policy, or `None` when IAM says there is none.
    ///
    /// The distinction matters: "no policy" is a real answer that makes every
    /// password rule fail on purpose, while a failed call must not be turned
    /// into "no policy" — that would invent a whole set of findings.
    async fn password_policy(&self) -> Result<Option<Arc<Value>>, ProviderError> {
        let resolved = self
            .memoized("iam.password_policy", || async {
                match self.iam_call("GetAccountPasswordPolicy", &[]).await {
                    Ok(doc) => Ok(doc
                        .pointer("/GetAccountPasswordPolicyResult/PasswordPolicy")
                        .map(|p| Arc::new(p.clone()))),
                    Err(ProviderError::NotFound(_)) => Ok(None),
                    Err(e) => Err(e),
                }
            })
            .await?;
        Ok(Option::clone(&resolved))
    }

    /// The account credential report, generated if needed.
    async fn credential_report(&self) -> Result<Arc<Vec<CredentialRow>>, ProviderError> {
        self.memoized("iam.credential_report", || self.fetch_credential_report())
            .await
    }

    async fn fetch_credential_report(&self) -> Result<Vec<CredentialRow>, ProviderError> {
        // GenerateCredentialReport is asynchronous: the first call on a cold
        // account returns STARTED and GetCredentialReport then fails with
        // ReportInProgress. Poll a bounded number of times rather than
        // returning an empty report, which would read as "no users".
        let mut csv: Option<String> = None;
        for attempt in 0..10u32 {
            let state = self
                .iam_call("GenerateCredentialReport", &[])
                .await?
                .pointer("/GenerateCredentialReportResult/State")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();

            if state == "COMPLETE" {
                let report = self.iam_call("GetCredentialReport", &[]).await?;
                let encoded = report
                    .pointer("/GetCredentialReportResult/Content")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        ProviderError::Api("IAM credential report has no Content".to_string())
                    })?;
                let decoded = decode_base64(encoded).ok_or_else(|| {
                    ProviderError::Api("IAM credential report is not valid base64".to_string())
                })?;
                csv = Some(String::from_utf8_lossy(&decoded).into_owned());
                break;
            }

            tracing::debug!(state = %state, attempt, "AWS: waiting for the IAM credential report");
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }

        // The report never became available within the polling budget. Not an
        // empty report: an empty report would read as "this account has no
        // users", which is a very different claim.
        let csv = csv.ok_or(ProviderError::Timeout)?;
        Ok(parse_credential_report(&csv))
    }

    /// IAM users as [`AuthorizationDetails`] carries them: the inline
    /// policies, attached policies, groups and permissions boundary that
    /// `iam:ListUsers` does not return.
    async fn iam_users(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        Ok(Arc::new(self.authorization_details().await?.users.clone()))
    }

    async fn gather_roles(&self, object: &str) -> Result<Vec<Value>, ProviderError> {
        let details = self.authorization_details().await?;
        let docs = self.managed_policy_documents().await?;
        let now = Utc::now();
        Ok(details
            .roles
            .iter()
            .filter_map(|r| normalize_role(object, r.get("Properties")?, &docs, now))
            .collect())
    }

    /// CIS 1.17 asks whether *the account* has a support role — one fact, one
    /// verdict. Stamping it on every role object instead meant an account with
    /// fifty roles reported the same finding fifty times.
    ///
    /// It gets its own object rather than joining the account summary so that a
    /// failed role listing costs only this check: the answer is only meaningful
    /// on a complete listing, and an incomplete one returns Err before reaching
    /// here.
    async fn gather_support_role(&self) -> Result<Vec<Value>, ProviderError> {
        let details = self.authorization_details().await?;
        let exists = details
            .roles
            .iter()
            .any(|r| managed_policy_arns(r.pointer("/Properties")).contains(&SUPPORT_ACCESS_ARN));
        Ok(vec![json!({ "support_role_exists": exists })])
    }

    async fn gather_iam_users_object(&self) -> Result<Vec<Value>, ProviderError> {
        let users = self.iam_users().await?;
        Ok(vec![iam_users_object(&users)])
    }

    async fn gather_users(&self) -> Result<Vec<Value>, ProviderError> {
        let report = self.credential_report().await?;
        let cc_users = self.iam_users().await?;
        let policy = self.password_policy().await?;

        let inline_counts: HashMap<String, u64> = cc_users
            .iter()
            .filter_map(|u| {
                let props = u.get("Properties")?;
                let name = props.get("UserName").and_then(|v| v.as_str())?;
                Some((name.to_string(), inline_policy_count(props)))
            })
            .collect();

        // Only present when the policy sets it; see `normalize_password_policy`.
        let max_age = policy
            .as_ref()
            .and_then(|p| p.get("MaxPasswordAge"))
            .and_then(as_u64);

        Ok(user_objects(&report, &inline_counts, max_age, Utc::now()))
    }

    async fn gather_credential_report(&self) -> Result<Vec<Value>, ProviderError> {
        let report = self.credential_report().await?;
        Ok(vec![credential_report_object(&report, Utc::now())?])
    }

    /// `AccountAccessKeysPresent` and `AccountMFAEnabled` from the account
    /// summary.
    async fn account_summary_counts(&self) -> Result<(i64, i64), ProviderError> {
        let doc = self.iam_call("GetAccountSummary", &[]).await?;
        let map = doc
            .pointer("/GetAccountSummaryResult/SummaryMap")
            .ok_or_else(|| ProviderError::Api("IAM GetAccountSummary has no SummaryMap".into()))?;
        let entries = summary_map(map);

        // Both counters are always present in a SummaryMap. If one is not, the
        // response is not the one we think we parsed, and guessing a 0 or a 1
        // would either invent or hide a root-account finding.
        let (Some(keys), Some(mfa)) = (
            entries.get("AccountAccessKeysPresent").copied(),
            entries.get("AccountMFAEnabled").copied(),
        ) else {
            return Err(ProviderError::Api(
                "IAM SummaryMap lacks AccountAccessKeysPresent or AccountMFAEnabled".to_string(),
            ));
        };

        Ok((keys, mfa))
    }

    async fn gather_account_summary(&self) -> Result<Vec<Value>, ProviderError> {
        let (keys, mfa) = self.account_summary_counts().await?;
        Ok(vec![json!({
            "account_access_keys_present": keys,
            "account_mfa_enabled": mfa,
        })])
    }

    async fn gather_password_policy(&self, object: &str) -> Result<Vec<Value>, ProviderError> {
        match self.password_policy().await? {
            Some(policy) => Ok(normalize_password_policy(object, &policy)
                .into_iter()
                .collect()),
            // IAM answered NoSuchEntity: the account has no password policy.
            // There is no object to describe, and fabricating one with zeroed
            // fields would report seven findings that describe our guess rather
            // than the account.
            None => {
                tracing::warn!(
                    "AWS: the account has no IAM password policy; {object} rules cannot be evaluated"
                );
                Ok(Vec::new())
            }
        }
    }

    async fn gather_virtual_mfa_devices(&self) -> Result<Vec<Value>, ProviderError> {
        let root_virtual_mfa = self.root_has_virtual_mfa().await?;
        Ok(vec![json!({ "root_virtual_mfa": root_virtual_mfa })])
    }

    /// Whether a virtual MFA device is assigned to the root user.
    async fn root_has_virtual_mfa(&self) -> Result<bool, ProviderError> {
        let mut root_virtual_mfa = false;
        let mut marker: Option<String> = None;
        loop {
            let params: Vec<(&str, String)> = match &marker {
                Some(m) => vec![("Marker", m.clone())],
                None => Vec::new(),
            };
            let doc = self.iam_call("ListVirtualMFADevices", &params).await?;
            let result = doc
                .get("ListVirtualMFADevicesResult")
                .ok_or_else(|| ProviderError::Api("IAM ListVirtualMFADevices: no result".into()))?;

            for device in members(result.get("VirtualMFADevices")) {
                // A virtual MFA device assigned to the root user means root is
                // *not* on hardware MFA, which is what CIS 1.6 asks.
                if device
                    .pointer("/User/Arn")
                    .and_then(|v| v.as_str())
                    .is_some_and(|arn| arn.ends_with(":root"))
                {
                    root_virtual_mfa = true;
                }
            }

            marker = next_marker(result);
            if marker.is_none() {
                break;
            }
        }
        Ok(root_virtual_mfa)
    }

    async fn gather_server_certificates(&self) -> Result<Vec<Value>, ProviderError> {
        let now = Utc::now();
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let params: Vec<(&str, String)> = match &marker {
                Some(m) => vec![("Marker", m.clone())],
                None => Vec::new(),
            };
            let doc = self.iam_call("ListServerCertificates", &params).await?;
            let result = doc.get("ListServerCertificatesResult").ok_or_else(|| {
                ProviderError::Api("IAM ListServerCertificates: no result".into())
            })?;

            for cert in members(result.get("ServerCertificateMetadataList")) {
                let Some(expiration) = cert.get("Expiration").and_then(|v| v.as_str()) else {
                    tracing::warn!("AWS: server certificate without an Expiration; skipped");
                    continue;
                };
                let Some(expires_at) = parse_aws_timestamp(expiration) else {
                    tracing::warn!(
                        expiration,
                        "AWS: unparseable server certificate expiry; skipped"
                    );
                    continue;
                };
                out.push(json!({
                    "name": cert.get("ServerCertificateName").cloned().unwrap_or(Value::Null),
                    "arn": cert.get("Arn").cloned().unwrap_or(Value::Null),
                    "expiration": expiration,
                    "expired": expires_at < now,
                }));
            }

            marker = next_marker(result);
            if marker.is_none() {
                break;
            }
        }
        Ok(out)
    }
}

// ─────────────── authorization details: users, groups, roles, policies ───────────────

/// `iam:GetAccountAuthorizationDetails`, every page merged, with each entity
/// reshaped to the CloudFormation property names (`UserName`, `Policies`,
/// `ManagedPolicyArns`…) the normalizers above were first written against.
///
/// One paginated call answers what Cloud Control needed one `GetResource` per
/// user and per role for, and it is the call AWS documents for exactly this
/// purpose (an IAM snapshot for audit).
#[derive(Debug, Default)]
pub(crate) struct AuthorizationDetails {
    pub users: Vec<Value>,
    pub groups: Vec<Value>,
    pub roles: Vec<Value>,
    /// Customer-managed policies: `PolicyName`, `Arn`, `AttachmentCount`,
    /// `Document` (the default version, parsed).
    pub policies: Vec<Value>,
}

/// `<member><PolicyName/><PolicyDocument/></member>` lists → CloudFormation's
/// `Policies: [{PolicyName, PolicyDocument}]`.
fn inline_list(entity: &Value, key: &str) -> Value {
    Value::Array(
        members(entity.get(key))
            .into_iter()
            .map(|m| {
                json!({
                    "PolicyName": m.get("PolicyName").cloned().unwrap_or(Value::Null),
                    "PolicyDocument": m.get("PolicyDocument").cloned().unwrap_or(Value::Null),
                })
            })
            .collect(),
    )
}

fn attached_arns(entity: &Value) -> Value {
    Value::Array(
        members(entity.get("AttachedManagedPolicies"))
            .into_iter()
            .filter_map(|m| m.get("PolicyArn").cloned())
            .collect(),
    )
}

fn text<'a>(entity: &'a Value, key: &str) -> Option<&'a str> {
    entity
        .get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

/// Copy the scalar fields that are present; an absent one stays absent.
fn copy_fields(entity: &Value, keys: &[&str], into: &mut Map<String, Value>) {
    for key in keys {
        if let Some(v) = text(entity, key) {
            into.insert((*key).to_string(), json!(v));
        }
    }
}

fn boundary_arn(entity: &Value) -> Option<&str> {
    entity
        .pointer("/PermissionsBoundary/PermissionsBoundaryArn")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
}

impl AuthorizationDetails {
    /// Merge one `GetAccountAuthorizationDetailsResult` page.
    fn merge_page(&mut self, result: &Value) {
        for u in members(result.get("UserDetailList")) {
            let Some(name) = text(u, "UserName") else {
                continue;
            };
            let mut p = Map::new();
            copy_fields(u, &["UserName", "Arn", "Path", "CreateDate"], &mut p);
            p.insert("Policies".into(), inline_list(u, "UserPolicyList"));
            p.insert("ManagedPolicyArns".into(), attached_arns(u));
            p.insert(
                "Groups".into(),
                Value::Array(members(u.get("GroupList")).into_iter().cloned().collect()),
            );
            if let Some(b) = boundary_arn(u) {
                p.insert("PermissionsBoundary".into(), json!(b));
            }
            self.users
                .push(json!({ "Identifier": name, "Properties": Value::Object(p) }));
        }
        for g in members(result.get("GroupDetailList")) {
            if text(g, "GroupName").is_none() {
                continue;
            }
            let mut p = Map::new();
            copy_fields(g, &["GroupName", "Arn", "Path", "CreateDate"], &mut p);
            p.insert("Policies".into(), inline_list(g, "GroupPolicyList"));
            p.insert("ManagedPolicyArns".into(), attached_arns(g));
            self.groups.push(json!({ "Properties": Value::Object(p) }));
        }
        for r in members(result.get("RoleDetailList")) {
            if text(r, "RoleName").is_none() {
                continue;
            }
            let mut p = Map::new();
            copy_fields(
                r,
                &[
                    "RoleName",
                    "Arn",
                    "Path",
                    "CreateDate",
                    "AssumeRolePolicyDocument",
                ],
                &mut p,
            );
            p.insert("Policies".into(), inline_list(r, "RolePolicyList"));
            p.insert("ManagedPolicyArns".into(), attached_arns(r));
            if let Some(used) = r
                .pointer("/RoleLastUsed/LastUsedDate")
                .and_then(|v| v.as_str())
            {
                if !used.is_empty() {
                    p.insert("RoleLastUsed".into(), json!(used));
                }
            }
            if let Some(b) = boundary_arn(r) {
                p.insert("PermissionsBoundary".into(), json!(b));
            }
            self.roles.push(json!({ "Properties": Value::Object(p) }));
        }
        for pol in members(result.get("Policies")) {
            let Some(arn) = text(pol, "Arn") else {
                continue;
            };
            let document = members(pol.get("PolicyVersionList"))
                .into_iter()
                .find(|v| v.get("IsDefaultVersion").and_then(as_bool) == Some(true))
                .and_then(|v| v.get("Document"))
                .and_then(policy_document);
            // A managed policy whose default version cannot be read cannot be
            // judged; it is left out rather than scored as harmless.
            let Some(document) = document else {
                tracing::warn!(
                    arn,
                    "AWS: managed policy without a readable default version; skipped"
                );
                continue;
            };
            self.policies.push(json!({
                "PolicyName": text(pol, "PolicyName"),
                "Arn": arn,
                "AttachmentCount": pol.get("AttachmentCount").and_then(as_u64).unwrap_or(0),
                "Document": document,
                "IsAwsManaged": false,
            }));
        }
    }
}

/// What a policy document grants, as the rules read it. Shared by managed and
/// inline policies.
fn policy_facts(doc: &Value, into: &mut Map<String, Value>) {
    let service_wildcards = service_wildcard_actions(doc);
    into.insert("has_admin_access".into(), json!(grants_full_admin(doc)));
    into.insert(
        "has_wildcard_action".into(),
        json!(!service_wildcards.is_empty()),
    );
    into.insert("service_wildcard_actions".into(), json!(service_wildcards));
    into.insert(
        "has_wildcard_resource".into(),
        json!(has_wildcard_resource(doc)),
    );
    into.insert(
        "allows_decrypt_on_all_kms_keys".into(),
        json!(allows_decrypt_on_all_kms_keys(doc)),
    );
    into.insert(
        "privilege_escalation_paths".into(),
        json!(privilege_escalation_paths(doc)),
    );
    into.insert(
        "allows_full_kms_access".into(),
        json!(allows_full_service(doc, "kms")),
    );
    into.insert(
        "allows_full_cloudtrail_access".into(),
        json!(allows_full_service(doc, "cloudtrail")),
    );
    into.insert(
        "allows_assume_any_role".into(),
        json!(allows(doc, "sts:AssumeRole", true)),
    );
}

/// How many users, groups and roles of the snapshot attach each managed
/// policy. Counted from the entities rather than read from `AttachmentCount`,
/// so the answer is consistent with the entity listing it was read with (and
/// an emulator's stale counter cannot make an unattached policy look
/// attached).
fn attachment_counts(details: &AuthorizationDetails) -> HashMap<String, u64> {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for entity in details
        .users
        .iter()
        .chain(&details.groups)
        .chain(&details.roles)
    {
        for arn in managed_policy_arns(entity.get("Properties")) {
            *counts.entry(arn.to_string()).or_default() += 1;
        }
    }
    counts
}

/// One `aws_iam_policy` per managed policy (customer-managed, and AWS-managed
/// ones attached in the account), `attachments` being its attachment count.
fn managed_policy_object(policy: &Value, attachments: u64) -> Option<Value> {
    let arn = policy.get("Arn")?.as_str()?;
    let doc = policy.get("Document")?;
    let mut obj = Map::new();
    obj.insert(
        "name".into(),
        policy.get("PolicyName").cloned().unwrap_or(Value::Null),
    );
    obj.insert("arn".into(), json!(arn));
    obj.insert(
        "is_aws_managed".into(),
        json!(policy
            .get("IsAwsManaged")
            .and_then(as_bool)
            .unwrap_or(false)),
    );
    obj.insert("attachment_count".into(), json!(attachments));
    obj.insert("is_attached".into(), json!(attachments > 0));
    // CIS 1.22 is about this one AWS-managed policy being attached at all.
    obj.insert(
        "allows_cloudshell_full_access".into(),
        json!(arn == CLOUDSHELL_FULL_ACCESS_ARN && attachments > 0),
    );
    policy_facts(doc, &mut obj);
    Some(Value::Object(obj))
}

/// One `aws_iam_inline_policy` per inline policy of a user, group or role.
fn inline_policy_objects(details: &AuthorizationDetails) -> Vec<Value> {
    let mut out = Vec::new();
    for (kind, list, name_key) in [
        ("user", &details.users, "UserName"),
        ("group", &details.groups, "GroupName"),
        ("role", &details.roles, "RoleName"),
    ] {
        for entity in list {
            let Some(props) = entity.get("Properties") else {
                continue;
            };
            for policy in props
                .get("Policies")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                let name = policy.get("PolicyName").cloned().unwrap_or(Value::Null);
                let Some(doc) = policy.get("PolicyDocument").and_then(policy_document) else {
                    tracing::warn!(%kind, policy = %name, "AWS: unreadable inline policy; skipped");
                    continue;
                };
                let mut obj = Map::new();
                obj.insert("name".into(), name);
                obj.insert("principal_type".into(), json!(kind));
                obj.insert(
                    "principal_name".into(),
                    props.get(name_key).cloned().unwrap_or(Value::Null),
                );
                obj.insert(
                    "principal_arn".into(),
                    props.get("Arn").cloned().unwrap_or(Value::Null),
                );
                policy_facts(&doc, &mut obj);
                out.push(Value::Object(obj));
            }
        }
    }
    out
}

fn groups_by_name(details: &AuthorizationDetails) -> HashMap<&str, &Value> {
    details
        .groups
        .iter()
        .filter_map(|g| {
            let props = g.get("Properties")?;
            Some((props.get("GroupName")?.as_str()?, props))
        })
        .collect()
}

fn user_group_names(props: &Value) -> Vec<&str> {
    string_list(props.get("Groups"))
}

/// One `aws_iam_group` per group.
fn group_objects(details: &AuthorizationDetails, docs: &PolicyDocs) -> Vec<Value> {
    details
        .groups
        .iter()
        .filter_map(|g| {
            let props = g.get("Properties")?;
            let name = props.get("GroupName")?.as_str()?;
            let members = details
                .users
                .iter()
                .filter(|u| {
                    u.get("Properties")
                        .is_some_and(|p| user_group_names(p).contains(&name))
                })
                .count();
            Some(json!({
                "name": name,
                "arn": props.get("Arn").cloned().unwrap_or(Value::Null),
                "users_count": members,
                "inline_policies_count": inline_policy_count(props),
                "attached_policies_count": managed_policy_arns(Some(props)).len(),
                "has_admin_access": entity_grants_admin(props, docs),
                "has_cloudshell_full_access":
                    entity_has_managed_policy(props, CLOUDSHELL_FULL_ACCESS_ARN),
            }))
        })
        .collect()
}

/// What IAM says about one user's sign-in credentials, read user by user.
#[derive(Debug, Clone, Default)]
pub(crate) struct UserCredentials {
    /// `GetLoginProfile`: present when the user has a console password.
    pub login_profile_created: Option<DateTime<Utc>>,
    pub has_login_profile: bool,
    /// `ListUsers` `PasswordLastUsed`: absent when the password was never used.
    pub password_last_used: Option<DateTime<Utc>>,
    /// `ListMFADevices` serial numbers.
    pub mfa_serials: Vec<String>,
    pub keys: Vec<UserAccessKey>,
}

#[derive(Debug, Clone)]
pub(crate) struct UserAccessKey {
    pub id: String,
    pub active: bool,
    pub created: Option<DateTime<Utc>>,
    pub last_used: Option<DateTime<Utc>>,
}

/// A virtual MFA device's serial number is its ARN (`arn:aws:iam::…:mfa/…`);
/// a hardware TOTP token has the vendor serial (`GAHT12345678`) and a FIDO
/// security key an `…:u2f/…` ARN.
fn is_virtual_mfa(serial: &str) -> bool {
    serial.starts_with("arn:") && serial.contains(":mfa/")
}

/// One `aws_iam_user`, or `None` when the user has no name.
fn user_detail_object(
    props: &Value,
    creds: &UserCredentials,
    groups: &HashMap<&str, &Value>,
    docs: &PolicyDocs,
    now: DateTime<Utc>,
) -> Option<Value> {
    let name = props.get("UserName")?.as_str()?;
    let created = props
        .get("CreateDate")
        .and_then(|v| v.as_str())
        .and_then(parse_aws_timestamp);
    let user_groups: Vec<&Value> = user_group_names(props)
        .iter()
        .filter_map(|g| groups.get(g).copied())
        .collect();

    let keys: Vec<Value> = creds
        .keys
        .iter()
        .map(|k| {
            // A key that has never been used has been unused since it was
            // created: that is what IAM's creation date states.
            let unused_since = k.last_used.or(k.created);
            json!({
                "id": k.id,
                "active": k.active,
                "age_days": k.created.map(|t| days_between(t, now)).unwrap_or(0),
                "unused_days": unused_since.map(|t| days_between(t, now)).unwrap_or(0),
                "never_used": k.last_used.is_none(),
            })
        })
        .collect();
    let active: Vec<&UserAccessKey> = creds.keys.iter().filter(|k| k.active).collect();
    let oldest_active = active
        .iter()
        .filter_map(|k| k.created)
        .map(|t| days_between(t, now))
        .max()
        .unwrap_or(0);
    let stalest_active = active
        .iter()
        .filter_map(|k| k.last_used.or(k.created))
        .map(|t| days_between(t, now))
        .max()
        .unwrap_or(0);

    // A console password that was never used has been unused since it was
    // set. A user without one has no unused password: 0, not a placeholder.
    let console_unused = if creds.has_login_profile {
        creds
            .password_last_used
            .or(creds.login_profile_created)
            .or(created)
            .map(|t| days_between(t, now))
            .unwrap_or(0)
    } else {
        0
    };

    let has_admin = entity_grants_admin(props, docs)
        || user_groups.iter().any(|g| entity_grants_admin(g, docs));
    let cloudshell = entity_has_managed_policy(props, CLOUDSHELL_FULL_ACCESS_ARN)
        || user_groups
            .iter()
            .any(|g| entity_has_managed_policy(g, CLOUDSHELL_FULL_ACCESS_ARN));

    Some(json!({
        "name": name,
        "arn": props.get("Arn").cloned().unwrap_or(Value::Null),
        "age_days": created.map(|t| days_between(t, now)).unwrap_or(0),
        "console_access": creds.has_login_profile,
        "console_password_unused_days": console_unused,
        "mfa_enabled": !creds.mfa_serials.is_empty(),
        "mfa_devices_count": creds.mfa_serials.len(),
        "hardware_mfa_enabled": creds.mfa_serials.iter().any(|s| !is_virtual_mfa(s)),
        "access_keys": keys,
        "active_access_keys_count": active.len(),
        "oldest_active_access_key_age_days": oldest_active,
        "stalest_active_access_key_unused_days": stalest_active,
        // CIS 1.11: a console user holding an active key that was never used
        // is the "key created at user setup by default" pattern.
        "console_user_with_unused_access_key":
            creds.has_login_profile && active.iter().any(|k| k.last_used.is_none()),
        "inline_policies_count": inline_policy_count(props),
        "attached_policies_count": managed_policy_arns(Some(props)).len(),
        "groups_count": user_groups.len(),
        "has_admin_access": has_admin,
        "has_cloudshell_full_access": cloudshell,
        "has_permissions_boundary": props.get("PermissionsBoundary").is_some(),
    }))
}

/// The account-level `aws_iam_account` object: the root user and the password
/// policy, the facts no per-user object can carry.
fn account_object(
    root_keys_present: i64,
    root_mfa: i64,
    root_virtual_mfa: bool,
    password_policy_exists: bool,
) -> Value {
    json!({
        "root_access_keys_present": root_keys_present > 0,
        "root_mfa_enabled": root_mfa > 0,
        // Hardware MFA on root: MFA is on and the device is not a virtual one.
        // `root_virtual_mfa` alone cannot say this — a root user with no MFA
        // at all has no virtual device either.
        "root_hardware_mfa_enabled": root_mfa > 0 && !root_virtual_mfa,
        "password_policy_exists": password_policy_exists,
    })
}

impl AwsProvider {
    /// Every page of a paginated IAM list call (`IsTruncated` / `Marker`), as
    /// the members of `list_key` under `<action>Result`.
    async fn iam_list(
        &self,
        action: &str,
        params: &[(&str, String)],
        list_key: &str,
    ) -> Result<Vec<Value>, ProviderError> {
        let result_key = format!("{action}Result");
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut p: Vec<(&str, String)> = params.to_vec();
            if let Some(m) = &marker {
                p.push(("Marker", m.clone()));
            }
            let doc = self.iam_call(action, &p).await?;
            let result = doc
                .get(&result_key)
                .ok_or_else(|| ProviderError::Api(format!("IAM {action}: no result")))?;
            out.extend(members(result.get(list_key)).into_iter().cloned());
            marker = next_marker(result);
            if marker.is_none() {
                return Ok(out);
            }
        }
    }

    pub(super) async fn authorization_details(
        &self,
    ) -> Result<Arc<AuthorizationDetails>, ProviderError> {
        self.memoized("iam.authorization_details", || async {
            let mut details = AuthorizationDetails::default();
            let mut marker: Option<String> = None;
            loop {
                let mut params: Vec<(&str, String)> = vec![
                    ("Filter.member.1", "User".into()),
                    ("Filter.member.2", "Group".into()),
                    ("Filter.member.3", "Role".into()),
                    ("Filter.member.4", "LocalManagedPolicy".into()),
                ];
                if let Some(m) = &marker {
                    params.push(("Marker", m.clone()));
                }
                let doc = self
                    .iam_call("GetAccountAuthorizationDetails", &params)
                    .await?;
                let result = doc
                    .get("GetAccountAuthorizationDetailsResult")
                    .ok_or_else(|| {
                        ProviderError::Api("IAM GetAccountAuthorizationDetails: no result".into())
                    })?;
                details.merge_page(result);
                marker = next_marker(result);
                if marker.is_none() {
                    return Ok(details);
                }
            }
        })
        .await
    }

    /// AWS-managed policies attached somewhere in the account, each with its
    /// default version's document. `GetAccountAuthorizationDetails` would
    /// return every AWS-managed policy in existence (over a thousand, several
    /// megabytes); `ListPolicies(OnlyAttached)` returns the few that matter.
    async fn aws_attached_policies(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        use futures::stream::{self, StreamExt, TryStreamExt};
        self.memoized("iam.aws_attached_policies", || async {
            let listed = self
                .iam_list(
                    "ListPolicies",
                    &[("Scope", "AWS".into()), ("OnlyAttached", "true".into())],
                    "Policies",
                )
                .await?;
            stream::iter(listed)
                .map(|p| async move {
                    let arn = text(&p, "Arn").ok_or_else(|| {
                        ProviderError::Api("IAM ListPolicies: a policy has no Arn".into())
                    })?;
                    let version = text(&p, "DefaultVersionId").ok_or_else(|| {
                        ProviderError::Api(format!(
                            "IAM ListPolicies: {arn} has no default version"
                        ))
                    })?;
                    let doc = self
                        .iam_call(
                            "GetPolicyVersion",
                            &[
                                ("PolicyArn", arn.to_string()),
                                ("VersionId", version.to_string()),
                            ],
                        )
                        .await?;
                    // An attached AWS-managed policy that cannot be read would
                    // hide an admin grant; the whole listing fails instead.
                    let document = doc
                        .pointer("/GetPolicyVersionResult/PolicyVersion/Document")
                        .and_then(policy_document)
                        .ok_or_else(|| {
                            ProviderError::Api(format!(
                                "IAM GetPolicyVersion: {arn} has no readable document"
                            ))
                        })?;
                    Ok::<Value, ProviderError>(json!({
                        "PolicyName": text(&p, "PolicyName"),
                        "Arn": arn,
                        "AttachmentCount": p.get("AttachmentCount").and_then(as_u64).unwrap_or(0),
                        "Document": document,
                        "IsAwsManaged": true,
                    }))
                })
                .buffer_unordered(self.concurrency)
                .try_collect::<Vec<Value>>()
                .await
        })
        .await
    }

    /// Customer-managed and attached AWS-managed documents, by ARN.
    async fn managed_policy_documents(&self) -> Result<PolicyDocs, ProviderError> {
        let details = self.authorization_details().await?;
        let aws = self.aws_attached_policies().await?;
        Ok(details
            .policies
            .iter()
            .chain(aws.iter())
            .filter_map(|p| {
                Some((
                    p.get("Arn")?.as_str()?.to_string(),
                    p.get("Document")?.clone(),
                ))
            })
            .collect())
    }

    async fn gather_managed_policies(&self) -> Result<Vec<Value>, ProviderError> {
        let details = self.authorization_details().await?;
        let aws = self.aws_attached_policies().await?;
        let counts = attachment_counts(&details);
        Ok(details
            .policies
            .iter()
            .chain(aws.iter())
            .filter_map(|p| {
                let arn = p.get("Arn")?.as_str()?;
                managed_policy_object(p, counts.get(arn).copied().unwrap_or(0))
            })
            .collect())
    }

    async fn gather_inline_policies(&self) -> Result<Vec<Value>, ProviderError> {
        Ok(inline_policy_objects(&*self.authorization_details().await?))
    }

    async fn gather_groups(&self) -> Result<Vec<Value>, ProviderError> {
        let details = self.authorization_details().await?;
        let docs = self.managed_policy_documents().await?;
        Ok(group_objects(&details, &docs))
    }

    /// One user's console password, MFA devices and access keys. Any failed
    /// call fails the user: a missing MFA listing must not read as "no MFA".
    async fn user_credentials(
        &self,
        user: &str,
        password_last_used: Option<DateTime<Utc>>,
    ) -> Result<UserCredentials, ProviderError> {
        let name = [("UserName", user.to_string())];
        let (has_login_profile, login_profile_created) =
            match self.iam_call("GetLoginProfile", &name).await {
                Ok(doc) => (
                    true,
                    doc.pointer("/GetLoginProfileResult/LoginProfile/CreateDate")
                        .and_then(|v| v.as_str())
                        .and_then(parse_aws_timestamp),
                ),
                // NoSuchEntity is IAM's answer for "this user has no password".
                Err(ProviderError::NotFound(_)) => (false, None),
                Err(e) => return Err(e),
            };
        let mfa_serials = self
            .iam_list("ListMFADevices", &name, "MFADevices")
            .await?
            .iter()
            .filter_map(|d| text(d, "SerialNumber").map(String::from))
            .collect();
        let mut keys = Vec::new();
        for key in self
            .iam_list("ListAccessKeys", &name, "AccessKeyMetadata")
            .await?
        {
            let Some(id) = text(&key, "AccessKeyId") else {
                continue;
            };
            let used = self
                .iam_call("GetAccessKeyLastUsed", &[("AccessKeyId", id.to_string())])
                .await?;
            keys.push(UserAccessKey {
                id: id.to_string(),
                active: text(&key, "Status") == Some("Active"),
                created: text(&key, "CreateDate").and_then(parse_aws_timestamp),
                last_used: used
                    .pointer("/GetAccessKeyLastUsedResult/AccessKeyLastUsed/LastUsedDate")
                    .and_then(|v| v.as_str())
                    .and_then(parse_aws_timestamp),
            });
        }
        Ok(UserCredentials {
            login_profile_created,
            has_login_profile,
            password_last_used,
            mfa_serials,
            keys,
        })
    }

    async fn gather_user_details(&self) -> Result<Vec<Value>, ProviderError> {
        use futures::stream::{self, StreamExt};
        let details = self.authorization_details().await?;
        let docs = self.managed_policy_documents().await?;
        // `PasswordLastUsed` is only in ListUsers.
        let password_used: HashMap<String, Option<DateTime<Utc>>> = self
            .iam_list("ListUsers", &[], "Users")
            .await?
            .iter()
            .filter_map(|u| {
                Some((
                    text(u, "UserName")?.to_string(),
                    text(u, "PasswordLastUsed").and_then(parse_aws_timestamp),
                ))
            })
            .collect();
        let groups = groups_by_name(&details);
        let now = Utc::now();

        let users: Vec<(&Value, String)> = details
            .users
            .iter()
            .filter_map(|u| {
                let props = u.get("Properties")?;
                Some((props, props.get("UserName")?.as_str()?.to_string()))
            })
            .collect();
        // Owned inputs: a stream of borrowed tuples trips the higher-ranked
        // lifetime check of the boxed gather future.
        let inputs: Vec<(usize, String, Option<DateTime<Utc>>)> = users
            .iter()
            .enumerate()
            .map(|(i, (_, name))| (i, name.clone(), password_used.get(name).copied().flatten()))
            .collect();
        let creds: Vec<(usize, Result<UserCredentials, ProviderError>)> = stream::iter(inputs)
            .map(|(i, name, used)| async move { (i, self.user_credentials(&name, used).await) })
            .buffer_unordered(self.concurrency)
            .collect()
            .await;

        let mut out = Vec::new();
        for (i, result) in creds {
            let (props, name) = &users[i];
            match result {
                Ok(c) => out.extend(user_detail_object(props, &c, &groups, &docs, now)),
                // Throttling or a missing permission fails the whole type:
                // a partial listing would read as fewer users than exist.
                Err(e @ (ProviderError::Auth(_) | ProviderError::RateLimited { .. })) => {
                    return Err(e)
                }
                // The user was deleted between the listing and the detail
                // reads; it no longer exists, so it has nothing to report.
                Err(ProviderError::NotFound(_)) => {
                    tracing::debug!(user = %name, "AWS: user vanished during the scan");
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    async fn gather_account(&self) -> Result<Vec<Value>, ProviderError> {
        let (keys, mfa) = self.account_summary_counts().await?;
        let root_virtual = self.root_has_virtual_mfa().await?;
        let policy = self.password_policy().await?;
        Ok(vec![account_object(
            keys,
            mfa,
            root_virtual,
            policy.is_some(),
        )])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 6, 1, 0, 0, 0).unwrap()
    }

    fn role(object: &str, props: &Value) -> Option<Value> {
        normalize_role(object, props, &HashMap::new(), now())
    }

    #[test]
    fn spots_a_star_principal_in_a_trust_policy() {
        let props = json!({
            "RoleName": "wide-open",
            "Arn": "arn:aws:iam::123456789012:role/wide-open",
            "AssumeRolePolicyDocument": {
                "Version": "2012-10-17",
                "Statement": [{ "Effect": "Allow", "Principal": { "AWS": "*" },
                                "Action": "sts:AssumeRole" }]
            }
        });
        let r = role("aws_iam_role", &props).unwrap();
        assert_eq!(r["has_star_principal"], json!(true));
        // The account-level support-role answer is no longer stamped on each
        // role; it has its own single-object type.
        assert_eq!(r.get("support_role_exists"), None);
    }

    #[test]
    fn cross_account_trust_needs_an_external_id() {
        let bare = json!({
            "RoleName": "vendor",
            "Arn": "arn:aws:iam::123456789012:role/vendor",
            "AssumeRolePolicyDocument": { "Statement": [{
                "Effect": "Allow",
                "Principal": { "AWS": "arn:aws:iam::210987654321:root" },
                "Action": "sts:AssumeRole"
            }]}
        });
        assert_eq!(
            role("aws_iam_role", &bare).unwrap()["cross_account_without_external_id"],
            json!(true)
        );

        let pinned = json!({
            "RoleName": "vendor",
            "Arn": "arn:aws:iam::123456789012:role/vendor",
            "AssumeRolePolicyDocument": { "Statement": [{
                "Effect": "Allow",
                "Principal": { "AWS": "arn:aws:iam::210987654321:root" },
                "Action": "sts:AssumeRole",
                "Condition": { "StringEquals": { "sts:ExternalId": "kxn-4f2a" } }
            }]}
        });
        assert_eq!(
            role("aws_iam_role", &pinned).unwrap()["cross_account_without_external_id"],
            json!(false)
        );

        // Same account is not cross-account, external id or not.
        let same = json!({
            "RoleName": "app",
            "Arn": "arn:aws:iam::123456789012:role/app",
            "AssumeRolePolicyDocument": { "Statement": [{
                "Effect": "Allow",
                "Principal": { "AWS": "arn:aws:iam::123456789012:root" },
                "Action": "sts:AssumeRole"
            }]}
        });
        assert_eq!(
            role("aws_iam_role", &same).unwrap()["cross_account_without_external_id"],
            json!(false)
        );

        // A service principal is not an account at all.
        let service = json!({
            "RoleName": "lambda-exec",
            "Arn": "arn:aws:iam::123456789012:role/lambda-exec",
            "AssumeRolePolicyDocument": { "Statement": [{
                "Effect": "Allow",
                "Principal": { "Service": "lambda.amazonaws.com" },
                "Action": "sts:AssumeRole"
            }]}
        });
        let s = role("aws_iam_role", &service).unwrap();
        assert_eq!(s["cross_account_without_external_id"], json!(false));
        assert_eq!(s["has_star_principal"], json!(false));
    }

    #[test]
    fn detects_admin_through_managed_and_inline_policies() {
        let base = |extra: Value| {
            let mut props = json!({
                "RoleName": "r",
                "Arn": "arn:aws:iam::123456789012:role/r",
                "AssumeRolePolicyDocument": { "Statement": [] }
            });
            let obj = props.as_object_mut().unwrap();
            for (k, v) in extra.as_object().unwrap() {
                obj.insert(k.clone(), v.clone());
            }
            props
        };

        let managed = base(json!({ "ManagedPolicyArns": [ADMINISTRATOR_ACCESS_ARN] }));
        assert_eq!(
            role("iam_role", &managed).unwrap()["has_admin_policy"],
            json!(true)
        );

        let inline = base(json!({ "Policies": [{
            "PolicyName": "everything",
            "PolicyDocument": { "Statement": [
                { "Effect": "Allow", "Action": "*", "Resource": "*" }
            ]}
        }]}));
        assert_eq!(
            role("iam_role", &inline).unwrap()["has_admin_policy"],
            json!(true)
        );

        let scoped = base(json!({ "Policies": [{
            "PolicyName": "reader",
            "PolicyDocument": { "Statement": [
                { "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "*" }
            ]}
        }]}));
        assert_eq!(
            role("iam_role", &scoped).unwrap()["has_admin_policy"],
            json!(false)
        );

        // A Deny on *:* is not an admin grant.
        let denied = base(json!({ "Policies": [{
            "PolicyName": "deny-all",
            "PolicyDocument": { "Statement": [
                { "Effect": "Deny", "Action": "*", "Resource": "*" }
            ]}
        }]}));
        assert_eq!(
            role("iam_role", &denied).unwrap()["has_admin_policy"],
            json!(false)
        );
    }

    #[test]
    fn a_role_without_a_trust_policy_is_dropped() {
        let props = json!({ "RoleName": "r", "Arn": "arn:aws:iam::123456789012:role/r" });
        assert!(role("aws_iam_role", &props).is_none());
    }

    #[test]
    fn reads_a_percent_encoded_trust_policy() {
        // The IAM Query API hands policy documents over percent-encoded.
        let encoded = "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22AWS%22%3A%22*%22%7D%7D%5D%7D";
        let doc = policy_document(&json!(encoded)).expect("percent-encoded JSON");
        assert!(trust_has_star_principal(&doc));
    }

    /// The documented GetAccountSummary response shape.
    #[test]
    fn parses_the_iam_account_summary() {
        let xml = r#"<GetAccountSummaryResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <GetAccountSummaryResult>
    <SummaryMap>
      <entry><key>Users</key><value>16</value></entry>
      <entry><key>AccountMFAEnabled</key><value>0</value></entry>
      <entry><key>AccountAccessKeysPresent</key><value>1</value></entry>
      <entry><key>Groups</key><value>3</value></entry>
    </SummaryMap>
  </GetAccountSummaryResult>
  <ResponseMetadata>
    <RequestId>f1e38443-f1ad-11df-b1ef-a9265EXAMPLE</RequestId>
  </ResponseMetadata>
</GetAccountSummaryResponse>"#;
        let doc = parse_xml(xml).expect("valid IAM XML");
        let map = summary_map(doc.pointer("/GetAccountSummaryResult/SummaryMap").unwrap());
        assert_eq!(map.get("AccountMFAEnabled"), Some(&0));
        assert_eq!(map.get("AccountAccessKeysPresent"), Some(&1));
        assert_eq!(map.get("Users"), Some(&16));
    }

    #[test]
    fn parses_the_iam_password_policy() {
        let xml = r#"<GetAccountPasswordPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <GetAccountPasswordPolicyResult>
    <PasswordPolicy>
      <AllowUsersToChangePassword>true</AllowUsersToChangePassword>
      <RequireUppercaseCharacters>true</RequireUppercaseCharacters>
      <RequireSymbols>true</RequireSymbols>
      <ExpirePasswords>true</ExpirePasswords>
      <PasswordReusePrevention>24</PasswordReusePrevention>
      <RequireLowercaseCharacters>true</RequireLowercaseCharacters>
      <MaxPasswordAge>90</MaxPasswordAge>
      <RequireNumbers>true</RequireNumbers>
      <MinimumPasswordLength>14</MinimumPasswordLength>
      <HardExpiry>false</HardExpiry>
    </PasswordPolicy>
  </GetAccountPasswordPolicyResult>
  <ResponseMetadata><RequestId>7a62c49f-347e-4fc4-9331-6e8eEXAMPLE</RequestId></ResponseMetadata>
</GetAccountPasswordPolicyResponse>"#;
        let doc = parse_xml(xml).unwrap();
        let policy = doc
            .pointer("/GetAccountPasswordPolicyResult/PasswordPolicy")
            .unwrap();

        let short = normalize_password_policy("aws_iam_account_password_policy", policy).unwrap();
        assert_eq!(short["minimum_password_length"], json!(14));
        assert_eq!(short["password_reuse_prevention"], json!(24));

        let full = normalize_password_policy("iam_account_password_policy", policy).unwrap();
        assert_eq!(full["max_password_age"], json!(90));
        assert_eq!(full["require_symbols"], json!(true));
        assert_eq!(full["require_numbers"], json!(true));
        assert_eq!(full["require_uppercase_characters"], json!(true));
        assert_eq!(full["require_lowercase_characters"], json!(true));
    }

    /// A policy that does not expire passwords has no `MaxPasswordAge` in the
    /// response. The field stays out — no invented number stands in for it.
    #[test]
    fn a_never_expiring_policy_carries_no_invented_max_age() {
        let policy = json!({
            "MinimumPasswordLength": "8",
            "RequireUppercaseCharacters": "false",
            "RequireLowercaseCharacters": "false",
            "RequireNumbers": "false",
            "RequireSymbols": "false",
            "ExpirePasswords": "false"
        });
        let full = normalize_password_policy("iam_account_password_policy", &policy).unwrap();
        assert!(full.get("max_password_age").is_none());
        assert!(full.get("password_reuse_prevention").is_none());
        assert_eq!(full["expire_passwords"], json!(false));
        assert_eq!(full["minimum_password_length"], json!(8));
    }

    #[test]
    fn parses_virtual_mfa_devices_and_spots_root() {
        let xml = r#"<ListVirtualMFADevicesResponse>
  <ListVirtualMFADevicesResult>
    <IsTruncated>false</IsTruncated>
    <VirtualMFADevices>
      <member>
        <SerialNumber>arn:aws:iam::123456789012:mfa/root-account-mfa-device</SerialNumber>
        <User>
          <UserId>123456789012</UserId>
          <Arn>arn:aws:iam::123456789012:root</Arn>
          <CreateDate>2024-01-15T10:00:00Z</CreateDate>
        </User>
        <EnableDate>2024-02-01T09:00:00Z</EnableDate>
      </member>
    </VirtualMFADevices>
  </ListVirtualMFADevicesResult>
</ListVirtualMFADevicesResponse>"#;
        let doc = parse_xml(xml).unwrap();
        let result = doc.get("ListVirtualMFADevicesResult").unwrap();
        let devices = members(result.get("VirtualMFADevices"));
        assert_eq!(devices.len(), 1);
        assert!(devices[0]
            .pointer("/User/Arn")
            .and_then(|v| v.as_str())
            .unwrap()
            .ends_with(":root"));
        assert!(next_marker(result).is_none());
    }

    #[test]
    fn parses_server_certificate_metadata() {
        let xml = r#"<ListServerCertificatesResponse>
  <ListServerCertificatesResult>
    <IsTruncated>false</IsTruncated>
    <ServerCertificateMetadataList>
      <member>
        <ServerCertificateId>ASCACKCEVSQ6C2EXAMPLE</ServerCertificateId>
        <ServerCertificateName>ProdServerCert</ServerCertificateName>
        <Expiration>2012-05-08T01:02:03Z</Expiration>
        <Path>/company/servercerts/</Path>
        <Arn>arn:aws:iam::123456789012:server-certificate/company/servercerts/ProdServerCert</Arn>
        <UploadDate>2010-05-08T01:02:03Z</UploadDate>
      </member>
    </ServerCertificateMetadataList>
  </ListServerCertificatesResult>
</ListServerCertificatesResponse>"#;
        let doc = parse_xml(xml).unwrap();
        let certs = members(
            doc.pointer("/ListServerCertificatesResult")
                .unwrap()
                .get("ServerCertificateMetadataList"),
        );
        let expiration = certs[0].get("Expiration").unwrap().as_str().unwrap();
        let expires_at = parse_aws_timestamp(expiration).unwrap();
        assert!(expires_at < now(), "2012 certificate is expired in 2025");
    }

    const REPORT_HEADER: &str = "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated";

    fn report(rows: &[&str]) -> Vec<CredentialRow> {
        let mut csv = String::from(REPORT_HEADER);
        for row in rows {
            csv.push('\n');
            csv.push_str(row);
        }
        parse_credential_report(&csv)
    }

    #[test]
    fn parses_a_credential_report_by_column_name() {
        let rows = report(&[
            "<root_account>,arn:aws:iam::123456789012:root,2024-01-15T10:00:00+00:00,not_supported,2025-03-01T08:30:00+00:00,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
            "alice,arn:aws:iam::123456789012:user/alice,2024-02-01T00:00:00+00:00,true,2025-05-30T12:00:00+00:00,2024-02-01T00:00:00+00:00,N/A,false,true,2025-01-01T00:00:00+00:00,2025-05-20T00:00:00+00:00,eu-west-3,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        assert_eq!(rows.len(), 2);

        let root = &rows[0];
        assert!(root.is_root);
        assert!(root.mfa_active);
        // `not_supported` is not `true`: it is not an answer at all.
        assert!(!root.password_enabled);
        assert!(!root.has_active_access_key());
        // 2025-03-01 → 2025-06-01
        assert_eq!(root.root_last_used_days(now()), Some(91));

        let alice = &rows[1];
        assert!(alice.password_enabled);
        assert!(!alice.mfa_active);
        assert!(alice.has_active_access_key());
        assert_eq!(alice.active_access_keys(), 1);
        assert_eq!(alice.oldest_active_key_age_days(now()), 151); // rotated 2025-01-01
        assert_eq!(alice.stalest_active_key_unused_days(now()), 12); // used 2025-05-20
    }

    /// A root account that has never signed in still has a creation date, and
    /// "unused since creation" is what the report is saying. Without this the
    /// property would be missing, the engine would read `""`, and CIS 1.7 would
    /// report that root is in daily use.
    #[test]
    fn a_never_used_root_is_measured_from_its_creation_date() {
        let rows = report(&[
            "<root_account>,arn:aws:iam::123456789012:root,2024-01-15T10:00:00+00:00,not_supported,no_information,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        assert_eq!(rows[0].root_last_used_days(now()), Some(502));
    }

    /// An active key that was never used is stale for as long as it has
    /// existed, not for zero days.
    #[test]
    fn an_active_but_never_used_key_is_stale_since_creation() {
        let rows = report(&[
            "bob,arn:aws:iam::123456789012:user/bob,2023-01-01T00:00:00+00:00,false,N/A,N/A,N/A,false,true,2024-06-01T00:00:00+00:00,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        assert_eq!(rows[0].stalest_active_key_unused_days(now()), 365);
        assert_eq!(rows[0].oldest_active_key_age_days(now()), 365);
    }

    /// Two active keys is the CIS 1.13 case, and the ages must come from the
    /// older one.
    #[test]
    fn counts_both_access_keys() {
        let rows = report(&[
            "carol,arn:aws:iam::123456789012:user/carol,2023-01-01T00:00:00+00:00,false,N/A,N/A,N/A,false,true,2025-05-01T00:00:00+00:00,2025-05-02T00:00:00+00:00,eu-west-3,s3,true,2024-01-01T00:00:00+00:00,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        assert_eq!(rows[0].active_access_keys(), 2);
        assert_eq!(rows[0].oldest_active_key_age_days(now()), 517); // the 2024 key
    }

    /// An inactive key is not a stale key: it is disabled, which is the state
    /// CIS 1.12 asks for.
    #[test]
    fn inactive_keys_do_not_count() {
        let rows = report(&[
            "dave,arn:aws:iam::123456789012:user/dave,2020-01-01T00:00:00+00:00,true,2025-05-31T00:00:00+00:00,N/A,N/A,true,false,2015-01-01T00:00:00+00:00,2015-02-01T00:00:00+00:00,us-east-1,iam,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        assert!(!rows[0].has_active_access_key());
        assert_eq!(rows[0].active_access_keys(), 0);
        assert_eq!(rows[0].oldest_active_key_age_days(now()), 0);
        assert_eq!(rows[0].stalest_active_key_unused_days(now()), 0);
    }

    /// Columns are looked up by name: AWS has appended columns to this report
    /// over the years, and positional parsing shifts every field when it does.
    #[test]
    fn column_order_does_not_matter() {
        let csv = "arn,user,mfa_active,access_key_1_active,access_key_1_last_rotated,user_creation_time,password_enabled\n\
                   arn:aws:iam::1:user/e,erin,true,true,2025-04-01T00:00:00+00:00,2024-01-01T00:00:00+00:00,true";
        let rows = parse_credential_report(csv);
        assert_eq!(rows[0].user, "erin");
        assert!(rows[0].mfa_active);
        assert_eq!(rows[0].oldest_active_key_age_days(now()), 61);
    }

    #[test]
    fn an_empty_report_is_empty_not_a_panic() {
        assert!(parse_credential_report("").is_empty());
        assert!(parse_credential_report(REPORT_HEADER).is_empty());
    }

    #[test]
    fn counts_inline_policies_and_reads_the_permissions_boundary() {
        let bounded = json!({
            "UserName": "alice",
            "Arn": "arn:aws:iam::123456789012:user/alice",
            "PermissionsBoundary": "arn:aws:iam::123456789012:policy/boundary",
            "Policies": [
                { "PolicyName": "p1", "PolicyDocument": { "Statement": [] } },
                { "PolicyName": "p2", "PolicyDocument": { "Statement": [] } }
            ]
        });
        assert_eq!(inline_policy_count(&bounded), 2);
        assert_eq!(
            bounded.get("PermissionsBoundary").and_then(|v| v.as_str()),
            Some("arn:aws:iam::123456789012:policy/boundary")
        );

        // CloudFormation omits both when they are not set.
        let plain = json!({ "UserName": "bob" });
        assert_eq!(inline_policy_count(&plain), 0);
        assert!(plain.get("PermissionsBoundary").is_none());
    }

    #[test]
    fn builds_the_account_level_iam_users_object() {
        let users = vec![
            json!({ "Identifier": "alice", "Properties": {
                "UserName": "alice",
                "PermissionsBoundary": "arn:aws:iam::123456789012:policy/boundary",
                "Policies": [{ "PolicyName": "p", "PolicyDocument": { "Statement": [] } }]
            }}),
            json!({ "Identifier": "bob", "Properties": { "UserName": "bob" } }),
        ];
        let object = iam_users_object(&users);
        assert_eq!(object["iam_user_count"], json!(2));

        let listed = object["users"].as_array().unwrap();
        assert_eq!(listed[0]["inline_policies_count"], json!(1));
        assert_eq!(
            listed[0]["permissions_boundary"],
            json!("arn:aws:iam::123456789012:policy/boundary")
        );
        // No boundary set is the empty string the NOT_ANY condition looks for.
        assert_eq!(listed[1]["inline_policies_count"], json!(0));
        assert_eq!(listed[1]["permissions_boundary"], json!(""));
    }

    #[test]
    fn builds_the_credential_report_object() {
        let rows = report(&[
            "<root_account>,arn:aws:iam::123456789012:root,2024-01-15T10:00:00+00:00,not_supported,2025-03-01T08:30:00+00:00,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
            "alice,arn:aws:iam::123456789012:user/alice,2024-02-01T00:00:00+00:00,true,2025-05-30T12:00:00+00:00,2024-02-01T00:00:00+00:00,N/A,false,true,2025-01-01T00:00:00+00:00,2025-05-20T00:00:00+00:00,eu-west-3,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        let object = credential_report_object(&rows, now()).unwrap();
        assert_eq!(object["root_last_used_days"], json!(91));

        let users = object["users"].as_array().unwrap();
        assert_eq!(
            users.len(),
            1,
            "root is reported through its own field, not as a user"
        );
        assert_eq!(users[0]["name"], json!("alice"));
        assert_eq!(users[0]["active_access_keys"], json!(1));
        assert_eq!(users[0]["access_key_age_days"], json!(151));
        assert_eq!(users[0]["access_key_last_used_days"], json!(12));
        // Console password, no MFA — the CIS 1.15 case.
        assert_eq!(users[0]["console_no_mfa"], json!(true));

        // Every property the NOT_ANY conditions read must be on each element,
        // or the engine reads "" and scores it.
        for property in [
            "access_key_age_days",
            "access_key_last_used_days",
            "active_access_keys",
            "console_no_mfa",
        ] {
            assert!(users[0].get(property).is_some(), "{property} missing");
        }
    }

    /// A report with no root row cannot answer CIS 1.7, and guessing would put
    /// a number on a question nobody asked AWS.
    #[test]
    fn a_report_without_root_is_an_error_not_a_guess() {
        let rows = report(&[
            "alice,arn:aws:iam::1:user/alice,2024-02-01T00:00:00+00:00,true,N/A,N/A,N/A,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        assert!(matches!(
            credential_report_object(&rows, now()),
            Err(ProviderError::Api(_))
        ));
    }

    #[test]
    fn builds_iam_user_objects_from_three_sources() {
        let rows = report(&[
            "<root_account>,arn:aws:iam::123456789012:root,2024-01-15T10:00:00+00:00,not_supported,2025-03-01T08:30:00+00:00,not_supported,not_supported,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
            "alice,arn:aws:iam::123456789012:user/alice,2024-02-01T00:00:00+00:00,true,2025-05-30T12:00:00+00:00,2024-02-01T00:00:00+00:00,N/A,false,true,2025-01-01T00:00:00+00:00,2025-05-20T00:00:00+00:00,eu-west-3,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        let inline: HashMap<String, u64> = [("alice".to_string(), 2u64)].into_iter().collect();

        let users = user_objects(&rows, &inline, Some(90), now());
        assert_eq!(users.len(), 1, "the <root_account> row is not an IAM user");

        let alice = &users[0];
        // All eight properties the iam_user rules read.
        for property in [
            "name",
            "has_access_key",
            "has_console_access",
            "mfa_active",
            "inline_policies_count",
            "access_key_age_days",
            "access_key_last_rotated_days",
            "password_max_age_days",
        ] {
            assert!(alice.get(property).is_some(), "{property} missing");
        }
        assert_eq!(alice["name"], json!("alice"));
        assert_eq!(alice["has_access_key"], json!(true));
        assert_eq!(alice["has_console_access"], json!(true));
        assert_eq!(alice["mfa_active"], json!(false));
        assert_eq!(alice["inline_policies_count"], json!(2));
        assert_eq!(alice["password_max_age_days"], json!(90));
    }

    /// A user the IAM listing did not return is skipped rather than given an
    /// inline-policy count of zero, which the engine would read as compliant.
    #[test]
    fn a_user_missing_from_the_listing_is_skipped() {
        let rows = report(&[
            "ghost,arn:aws:iam::1:user/ghost,2024-02-01T00:00:00+00:00,true,N/A,N/A,N/A,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        assert!(user_objects(&rows, &HashMap::new(), Some(90), now()).is_empty());
    }

    /// With no expiry in the password policy the field is absent, and it is the
    /// only one that may be: everything else the rules read is still there.
    #[test]
    fn users_carry_no_invented_password_age() {
        let rows = report(&[
            "alice,arn:aws:iam::1:user/alice,2024-02-01T00:00:00+00:00,true,N/A,N/A,N/A,true,false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A",
        ]);
        let inline: HashMap<String, u64> = [("alice".to_string(), 0u64)].into_iter().collect();
        let users = user_objects(&rows, &inline, None, now());
        assert!(users[0].get("password_max_age_days").is_none());
        assert_eq!(users[0]["inline_policies_count"], json!(0));
    }

    #[test]
    fn account_ids_are_read_out_of_arns() {
        assert_eq!(
            account_id_from_arn("arn:aws:iam::123456789012:role/app").as_deref(),
            Some("123456789012")
        );
        assert_eq!(account_id_from_arn("arn:aws:iam::aws:policy/X"), None);
        assert_eq!(
            twelve_digit_account("210987654321").as_deref(),
            Some("210987654321")
        );
        assert_eq!(twelve_digit_account("not-an-account"), None);
    }

    // ── GetAccountAuthorizationDetails and what is built from it ─────────

    /// Shaped on the example of the IAM API reference
    /// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html):
    /// Alice in the Admins group with an inline policy, the Admins group with
    /// a customer-managed policy, an EC2 role, and the documents percent-encoded
    /// as IAM sends them.
    const GAAD: &str = r#"<GetAccountAuthorizationDetailsResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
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
      <UserPolicyList>
        <member>
          <PolicyName>DenyBilling</PolicyName>
          <PolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Deny%22%2C%22Action%22%3A%22aws-portal%3A%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D</PolicyDocument>
        </member>
      </UserPolicyList>
    </member>
    <member>
      <GroupList/>
      <AttachedManagedPolicies>
        <member>
          <PolicyName>AdministratorAccess</PolicyName>
          <PolicyArn>arn:aws:iam::aws:policy/AdministratorAccess</PolicyArn>
        </member>
      </AttachedManagedPolicies>
      <UserName>Bob</UserName>
      <Arn>arn:aws:iam::123456789012:user/Bob</Arn>
      <CreateDate>2013-10-14T18:32:24Z</CreateDate>
      <UserPolicyList/>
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
          <PolicyName>create-update-delete-set-managed-policies</PolicyName>
          <PolicyArn>arn:aws:iam::123456789012:policy/create-update-delete-set-managed-policies</PolicyArn>
        </member>
      </AttachedManagedPolicies>
      <GroupName>Admins</GroupName>
      <Path>/</Path>
      <Arn>arn:aws:iam::123456789012:group/Admins</Arn>
      <CreateDate>2013-10-14T18:32:24Z</CreateDate>
      <GroupPolicyList/>
    </member>
  </GroupDetailList>
  <RoleDetailList>
    <member>
      <RolePolicyList/>
      <AttachedManagedPolicies/>
      <InstanceProfileList/>
      <RoleId>AROA1234567890EXAMPLE</RoleId>
      <Path>/</Path>
      <RoleName>EC2role</RoleName>
      <Arn>arn:aws:iam::123456789012:role/EC2role</Arn>
      <CreateDate>2014-07-30T17:09:20Z</CreateDate>
      <AssumeRolePolicyDocument>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Principal%22%3A%7B%22Service%22%3A%22ec2.amazonaws.com%22%7D%2C%22Action%22%3A%22sts%3AAssumeRole%22%7D%5D%7D</AssumeRolePolicyDocument>
      <RoleLastUsed><LastUsedDate>2025-05-31T00:00:00Z</LastUsedDate><Region>us-east-1</Region></RoleLastUsed>
    </member>
  </RoleDetailList>
  <Policies>
    <member>
      <PolicyName>create-update-delete-set-managed-policies</PolicyName>
      <DefaultVersionId>v1</DefaultVersionId>
      <PolicyId>ANPAJ2UCCR6DPCEXAMPLE</PolicyId>
      <Path>/</Path>
      <PolicyVersionList>
        <member>
          <Document>%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%5B%22iam%3ACreatePolicy%22%2C%22iam%3ACreatePolicyVersion%22%2C%22iam%3ADeletePolicy%22%2C%22iam%3ADeletePolicyVersion%22%2C%22iam%3AGetPolicy%22%2C%22iam%3AGetPolicyVersion%22%2C%22iam%3AListPolicies%22%2C%22iam%3AListPolicyVersions%22%2C%22iam%3ASetDefaultPolicyVersion%22%5D%2C%22Resource%22%3A%22%2A%22%7D%7D</Document>
          <IsDefaultVersion>true</IsDefaultVersion>
          <VersionId>v1</VersionId>
          <CreateDate>2015-02-06T19:58:34Z</CreateDate>
        </member>
      </PolicyVersionList>
      <Arn>arn:aws:iam::123456789012:policy/create-update-delete-set-managed-policies</Arn>
      <AttachmentCount>1</AttachmentCount>
      <CreateDate>2015-02-06T19:58:34Z</CreateDate>
      <IsAttachable>true</IsAttachable>
      <UpdateDate>2015-02-06T19:58:34Z</UpdateDate>
    </member>
    <member>
      <PolicyName>no-default-version</PolicyName>
      <Arn>arn:aws:iam::123456789012:policy/no-default-version</Arn>
      <PolicyVersionList/>
      <AttachmentCount>0</AttachmentCount>
    </member>
  </Policies>
</GetAccountAuthorizationDetailsResult>
</GetAccountAuthorizationDetailsResponse>"#;

    fn details() -> AuthorizationDetails {
        let doc = parse_xml(GAAD).unwrap();
        let mut d = AuthorizationDetails::default();
        d.merge_page(&doc["GetAccountAuthorizationDetailsResult"]);
        d
    }

    fn docs(d: &AuthorizationDetails) -> PolicyDocs {
        d.policies
            .iter()
            .map(|p| {
                (
                    p["Arn"].as_str().unwrap().to_string(),
                    p["Document"].clone(),
                )
            })
            .collect()
    }

    #[test]
    fn reshapes_authorization_details_like_cloudformation() {
        let d = details();
        assert_eq!(d.users.len(), 2);
        assert_eq!(d.groups.len(), 1);
        assert_eq!(d.roles.len(), 1);
        // The policy without a readable default version is left out.
        assert_eq!(d.policies.len(), 1);

        let alice = &d.users[0]["Properties"];
        assert_eq!(alice["UserName"], json!("Alice"));
        assert_eq!(alice["Groups"], json!(["Admins"]));
        assert_eq!(inline_policy_count(alice), 1);
        let bob = &d.users[1]["Properties"];
        assert_eq!(
            bob["PermissionsBoundary"],
            json!("arn:aws:iam::123456789012:policy/Boundary")
        );
        // The pre-existing account-level object still reads the same shape.
        let users = iam_users_object(&d.users);
        assert_eq!(users["iam_user_count"], json!(2));
        assert_eq!(users["users"][0]["inline_policies_count"], json!(1));
        assert_eq!(users["users"][0]["permissions_boundary"], json!(""));
    }

    #[test]
    fn managed_and_inline_policy_objects() {
        let d = details();
        let counts = attachment_counts(&d);
        let arn = d.policies[0]["Arn"].as_str().unwrap();
        // Attached to the Admins group.
        assert_eq!(counts.get(arn), Some(&1));
        let p = managed_policy_object(&d.policies[0], counts[arn]).unwrap();
        assert_eq!(p["is_attached"], json!(true));
        assert_eq!(p["is_aws_managed"], json!(false));
        assert_eq!(p["has_admin_access"], json!(false));
        assert_eq!(p["has_wildcard_resource"], json!(true));
        let paths = p["privilege_escalation_paths"].as_array().unwrap();
        assert!(paths.contains(&json!("iam:CreatePolicyVersion")));
        assert!(paths.contains(&json!("iam:SetDefaultPolicyVersion")));
        assert_eq!(p["allows_cloudshell_full_access"], json!(false));

        let cloudshell = json!({
            "PolicyName": "AWSCloudShellFullAccess", "Arn": CLOUDSHELL_FULL_ACCESS_ARN,
            "AttachmentCount": 2, "IsAwsManaged": true,
            "Document": {"Statement": [{"Effect": "Allow", "Action": ["cloudshell:*"], "Resource": "*"}]}
        });
        let attached = managed_policy_object(&cloudshell, 2).unwrap();
        assert_eq!(attached["allows_cloudshell_full_access"], json!(true));
        let detached = managed_policy_object(&cloudshell, 0).unwrap();
        assert_eq!(detached["allows_cloudshell_full_access"], json!(false));
        assert_eq!(detached["is_attached"], json!(false));
        let cloudshell = attached;
        assert_eq!(
            cloudshell["service_wildcard_actions"],
            json!(["cloudshell:*"])
        );

        let inline = inline_policy_objects(&d);
        assert_eq!(inline.len(), 1);
        assert_eq!(inline[0]["principal_type"], json!("user"));
        assert_eq!(inline[0]["principal_name"], json!("Alice"));
        // A Deny grants nothing.
        assert_eq!(inline[0]["has_wildcard_action"], json!(false));
        assert_eq!(inline[0]["has_admin_access"], json!(false));
    }

    #[test]
    fn groups_count_members_and_resolve_managed_documents() {
        let d = details();
        let g = group_objects(&d, &docs(&d));
        assert_eq!(g.len(), 1);
        assert_eq!(g[0]["users_count"], json!(1));
        assert_eq!(g[0]["attached_policies_count"], json!(1));
        assert_eq!(g[0]["has_admin_access"], json!(false));
    }

    #[test]
    fn roles_from_authorization_details() {
        let d = details();
        let r =
            normalize_role("aws_iam_role", &d.roles[0]["Properties"], &docs(&d), now()).unwrap();
        assert_eq!(r["is_service_linked"], json!(false));
        // EC2 assumes its instance role for itself: not a confused deputy.
        assert_eq!(r["service_trust_without_source_condition"], json!(false));
        assert_eq!(r["unused_days"], json!(1));
        assert_eq!(r["has_admin_policy"], json!(false));

        let mut admin = d.roles[0]["Properties"].clone();
        admin["ManagedPolicyArns"] = json!(["arn:aws:iam::123456789012:policy/full"]);
        admin.as_object_mut().unwrap().remove("RoleLastUsed");
        let mut extra = docs(&d);
        extra.insert(
            "arn:aws:iam::123456789012:policy/full".into(),
            json!({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
        );
        let r = normalize_role("aws_iam_role", &admin, &extra, now()).unwrap();
        assert_eq!(r["has_admin_policy"], json!(true));
        // Never used: unused since its creation date.
        assert_eq!(r["unused_days"], json!(3958));
        let r = normalize_role("iam_role", &admin, &extra, now()).unwrap();
        assert_eq!(r["has_admin_policy"], json!(true));
    }

    #[test]
    fn a_service_trust_with_a_source_condition_is_scoped() {
        let scoped = json!({"Statement": [{"Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": "123456789012"}}}]});
        assert!(!trust_lets_a_service_in_without_source_condition(&scoped));
        let open = json!({"Statement": [{"Effect": "Allow",
            "Principal": {"Service": ["config.amazonaws.com", "ec2.amazonaws.com"]}, "Action": "sts:AssumeRole"}]});
        assert!(trust_lets_a_service_in_without_source_condition(&open));
        let account = json!({"Statement": [{"Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "sts:AssumeRole"}]});
        assert!(!trust_lets_a_service_in_without_source_condition(&account));
    }

    fn ts(s: &str) -> Option<DateTime<Utc>> {
        parse_aws_timestamp(s)
    }

    #[test]
    fn builds_a_user_from_its_credentials() {
        let d = details();
        let docs = docs(&d);
        let groups = groups_by_name(&d);
        let creds = UserCredentials {
            has_login_profile: true,
            login_profile_created: ts("2025-01-01T00:00:00Z"),
            password_last_used: None,
            mfa_serials: vec!["arn:aws:iam::123456789012:mfa/Alice".into()],
            keys: vec![
                UserAccessKey {
                    id: "AKIAIOSFODNN7EXAMPLE".into(),
                    active: true,
                    created: ts("2025-01-01T00:00:00Z"),
                    last_used: None,
                },
                UserAccessKey {
                    id: "AKIAI44QH8DHBEXAMPLE".into(),
                    active: true,
                    created: ts("2025-05-01T00:00:00Z"),
                    last_used: ts("2025-05-30T00:00:00Z"),
                },
            ],
        };
        let u =
            user_detail_object(&d.users[0]["Properties"], &creds, &groups, &docs, now()).unwrap();
        assert_eq!(u["console_access"], json!(true));
        // Never used since the password was set on 2025-01-01.
        assert_eq!(u["console_password_unused_days"], json!(151));
        assert_eq!(u["mfa_enabled"], json!(true));
        assert_eq!(u["hardware_mfa_enabled"], json!(false));
        assert_eq!(u["active_access_keys_count"], json!(2));
        assert_eq!(u["oldest_active_access_key_age_days"], json!(151));
        assert_eq!(u["stalest_active_access_key_unused_days"], json!(151));
        assert_eq!(u["console_user_with_unused_access_key"], json!(true));
        assert_eq!(u["inline_policies_count"], json!(1));
        assert_eq!(u["groups_count"], json!(1));
        assert_eq!(u["has_admin_access"], json!(false));
        assert_eq!(u["access_keys"][1]["unused_days"], json!(2));
        assert_eq!(u["access_keys"][0]["never_used"], json!(true));

        // Bob: AdministratorAccess by ARN, a FIDO key, no password, no key.
        let creds = UserCredentials {
            mfa_serials: vec!["arn:aws:iam::123456789012:u2f/user/Bob/key-ABC".into()],
            ..Default::default()
        };
        let b =
            user_detail_object(&d.users[1]["Properties"], &creds, &groups, &docs, now()).unwrap();
        assert_eq!(b["has_admin_access"], json!(true));
        assert_eq!(b["hardware_mfa_enabled"], json!(true));
        assert_eq!(b["console_access"], json!(false));
        assert_eq!(b["console_password_unused_days"], json!(0));
        assert_eq!(b["console_user_with_unused_access_key"], json!(false));
        assert_eq!(b["attached_policies_count"], json!(1));
        assert_eq!(b["has_permissions_boundary"], json!(true));
    }

    #[test]
    fn admin_through_a_group_counts_for_the_user() {
        let d = details();
        let mut docs = docs(&d);
        docs.insert(
            "arn:aws:iam::123456789012:policy/create-update-delete-set-managed-policies".into(),
            json!({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}),
        );
        let groups = groups_by_name(&d);
        let u = user_detail_object(
            &d.users[0]["Properties"],
            &UserCredentials::default(),
            &groups,
            &docs,
            now(),
        )
        .unwrap();
        assert_eq!(u["has_admin_access"], json!(true));
    }

    #[test]
    fn the_account_object_tells_hardware_from_no_mfa() {
        let none = account_object(0, 0, false, false);
        assert_eq!(none["root_mfa_enabled"], json!(false));
        // No MFA at all is not hardware MFA, even though no virtual device
        // is assigned to root.
        assert_eq!(none["root_hardware_mfa_enabled"], json!(false));
        assert_eq!(none["password_policy_exists"], json!(false));
        let virt = account_object(1, 1, true, true);
        assert_eq!(virt["root_access_keys_present"], json!(true));
        assert_eq!(virt["root_hardware_mfa_enabled"], json!(false));
        assert_eq!(
            account_object(0, 1, false, true)["root_hardware_mfa_enabled"],
            json!(true)
        );
    }
}
