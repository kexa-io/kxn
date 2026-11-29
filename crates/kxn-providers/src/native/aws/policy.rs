//! Reading IAM policy documents: identity policies (what a user, group or role
//! may do) and resource policies (who may use a KMS key or a secret).
//!
//! This is a static reading of one document, not the IAM policy evaluation
//! logic: it does not combine policies, follow permission boundaries or SCPs,
//! or evaluate conditions. Each helper says which simplification it makes. The
//! direction of every simplification is the same: a grant is reported when the
//! document states it, and an explicit unconditional `Deny` in the same
//! document removes it.

use serde_json::Value;

/// A policy document as AWS hands it over: already an object, a JSON string,
/// or a percent-encoded JSON string (the IAM Query API's form).
pub(super) fn policy_document(raw: &Value) -> Option<Value> {
    match raw {
        Value::Object(_) => Some(raw.clone()),
        Value::String(s) => serde_json::from_str(s)
            .ok()
            .or_else(|| serde_json::from_str(&super::util::percent_decode(s)).ok()),
        _ => None,
    }
}

pub(super) fn statements(doc: &Value) -> Vec<&Value> {
    match doc.get("Statement") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => Vec::new(),
    }
}

/// A JSON field that AWS renders as either a scalar or a list.
pub(super) fn string_list(v: Option<&Value>) -> Vec<&str> {
    match v {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect(),
        _ => Vec::new(),
    }
}

pub(super) fn is_allow(stmt: &Value) -> bool {
    stmt.get("Effect").and_then(|v| v.as_str()) == Some("Allow")
}

fn is_deny(stmt: &Value) -> bool {
    stmt.get("Effect").and_then(|v| v.as_str()) == Some("Deny")
}

/// IAM action matching: case-insensitive, `*` matches any run of characters
/// and `?` a single one (`s3:Get*` matches `s3:GetObject`).
pub(super) fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let v: Vec<char> = value.to_ascii_lowercase().chars().collect();
    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while vi < v.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == v[vi]) {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = vi;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            vi = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Does this statement's action clause cover `action`? `NotAction` covers
/// every action it does not list.
pub(super) fn statement_covers_action(stmt: &Value, action: &str) -> bool {
    if let Some(not) = stmt.get("NotAction") {
        return !string_list(Some(not))
            .iter()
            .any(|p| wildcard_match(p, action));
    }
    string_list(stmt.get("Action"))
        .iter()
        .any(|p| wildcard_match(p, action))
}

fn resource_is_everything(stmt: &Value) -> bool {
    // `NotResource` covers everything but what it lists, which for the
    // purpose of "on every resource" is the same thing.
    stmt.get("NotResource").is_some() || string_list(stmt.get("Resource")).contains(&"*")
}

/// True when an unconditional `Deny` on every resource in this document takes
/// `action` away again.
fn denied_everywhere(doc: &Value, action: &str) -> bool {
    statements(doc).iter().any(|stmt| {
        is_deny(stmt)
            && stmt.get("Condition").is_none()
            && resource_is_everything(stmt)
            && statement_covers_action(stmt, action)
    })
}

/// The document allows `action` on some resource (any resource when
/// `everywhere` is false, `*` only when true). Conditions on the `Allow` are
/// not evaluated: a conditional grant is still a grant.
pub(super) fn allows(doc: &Value, action: &str, everywhere: bool) -> bool {
    let granted = statements(doc).iter().any(|stmt| {
        is_allow(stmt)
            && statement_covers_action(stmt, action)
            && (!everywhere || resource_is_everything(stmt))
    });
    granted && !denied_everywhere(doc, action)
}

/// `Action: "*"` on `Resource: "*"` in a single Allow — the `*:*` grant of CIS
/// AWS Foundations 1.16. `NotAction` is not counted, as CIS does not count it.
pub(super) fn grants_full_admin(doc: &Value) -> bool {
    statements(doc).iter().any(|stmt| {
        is_allow(stmt)
            && string_list(stmt.get("Action"))
                .iter()
                .any(|a| *a == "*" || *a == "*:*")
            && string_list(stmt.get("Resource")).contains(&"*")
    })
}

/// Every Allow action that is a whole service (`s3:*`) or everything (`*`).
pub(super) fn service_wildcard_actions(doc: &Value) -> Vec<String> {
    let mut out: Vec<String> = statements(doc)
        .iter()
        .filter(|s| is_allow(s))
        .flat_map(|s| string_list(s.get("Action")))
        .filter(|a| *a == "*" || a.ends_with(":*"))
        .map(|a| a.to_ascii_lowercase())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// An Allow on `Resource: "*"` (or `NotResource`).
pub(super) fn has_wildcard_resource(doc: &Value) -> bool {
    statements(doc)
        .iter()
        .any(|s| is_allow(s) && resource_is_everything(s))
}

/// An Allow that names a whole service: `Action: "kms:*"` (or `*`).
pub(super) fn allows_full_service(doc: &Value, service: &str) -> bool {
    let target = format!("{service}:*");
    statements(doc).iter().any(|stmt| {
        is_allow(stmt)
            && string_list(stmt.get("Action"))
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&target))
    })
}

/// AWS Foundational Security Best Practices KMS.1 / KMS.2: decryption allowed
/// on every KMS key (`kms:Decrypt` or `kms:ReEncryptFrom` on `*`).
pub(super) fn allows_decrypt_on_all_kms_keys(doc: &Value) -> bool {
    ["kms:Decrypt", "kms:ReEncryptFrom"].iter().any(|action| {
        let granted = statements(doc).iter().any(|stmt| {
            is_allow(stmt)
                && statement_covers_action(stmt, action)
                && (resource_is_everything(stmt)
                    || string_list(stmt.get("Resource")).iter().any(|r| {
                        // Every key of an account or region: `key/*`, or a
                        // wildcard after the service.
                        r.starts_with("arn:aws:kms:")
                            && (r.ends_with(":key/*") || r.ends_with(":*"))
                    }))
        });
        granted && !denied_everywhere(doc, action)
    })
}

/// Known privilege-escalation paths: one action, or a set of actions that
/// together let a principal grant itself more than it has (the paths published
/// by Rhino Security Labs and checked by Prowler's
/// `iam_policy_allows_privilege_escalation`). Every action of a path must be
/// allowed; resources are not narrowed.
const ESCALATION_PATHS: &[&[&str]] = &[
    &["iam:CreatePolicyVersion"],
    &["iam:SetDefaultPolicyVersion"],
    &["iam:CreateAccessKey"],
    &["iam:CreateLoginProfile"],
    &["iam:UpdateLoginProfile"],
    &["iam:AttachUserPolicy"],
    &["iam:AttachGroupPolicy"],
    &["iam:AttachRolePolicy"],
    &["iam:PutUserPolicy"],
    &["iam:PutGroupPolicy"],
    &["iam:PutRolePolicy"],
    &["iam:AddUserToGroup"],
    &["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
    &["iam:PassRole", "ec2:RunInstances"],
    &[
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:InvokeFunction",
    ],
    &[
        "iam:PassRole",
        "lambda:CreateFunction",
        "lambda:CreateEventSourceMapping",
    ],
    &["lambda:UpdateFunctionCode"],
    &["iam:PassRole", "glue:CreateDevEndpoint"],
    &["glue:UpdateDevEndpoint"],
    &["iam:PassRole", "cloudformation:CreateStack"],
    &[
        "iam:PassRole",
        "datapipeline:CreatePipeline",
        "datapipeline:PutPipelineDefinition",
    ],
];

/// The escalation paths this document opens, each written `a+b`.
pub(super) fn privilege_escalation_paths(doc: &Value) -> Vec<String> {
    ESCALATION_PATHS
        .iter()
        .filter(|path| path.iter().all(|action| allows(doc, action, false)))
        .map(|path| path.join("+"))
        .collect()
}

/// Condition keys that tie a resource policy statement to known callers. A
/// statement with `Principal: "*"` and one of these (with a value other than
/// `*`) is scoped, not public.
const RESTRICTING_CONDITION_KEYS: &[&str] = &[
    "aws:sourceaccount",
    "aws:sourceowner",
    "aws:sourcearn",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:sourceip",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:userid",
    "kms:calleraccount",
];

fn principal_is_star(stmt: &Value) -> bool {
    match stmt.get("Principal") {
        Some(Value::String(s)) => s == "*",
        Some(p @ Value::Object(_)) => string_list(p.get("AWS")).contains(&"*"),
        _ => false,
    }
}

fn condition_restricts_caller(condition: Option<&Value>) -> bool {
    let Some(Value::Object(operators)) = condition else {
        return false;
    };
    operators.values().any(|keys| match keys {
        Value::Object(map) => map.iter().any(|(k, v)| {
            RESTRICTING_CONDITION_KEYS.contains(&k.to_ascii_lowercase().as_str())
                && !string_list(Some(v)).iter().all(|x| *x == "*")
        }),
        _ => false,
    })
}

/// A resource policy that lets anyone (`Principal: "*"`) in, with no condition
/// that narrows the caller to an account, an organization, a network or a
/// source resource.
pub(super) fn is_public(doc: &Value) -> bool {
    statements(doc).iter().any(|stmt| {
        is_allow(stmt)
            && principal_is_star(stmt)
            && !condition_restricts_caller(stmt.get("Condition"))
    })
}

pub(super) fn twelve_digit_account(s: &str) -> Option<String> {
    (s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.to_string())
}

pub(super) fn account_id_from_arn(arn: &str) -> Option<String> {
    let account = arn.split(':').nth(4)?;
    twelve_digit_account(account)
}

/// Accounts other than `own_account` that an Allow statement names as an AWS
/// principal, sorted and deduplicated. `*` is not an account; [`is_public`]
/// reports it.
pub(super) fn foreign_accounts(doc: &Value, own_account: &str) -> Vec<String> {
    let mut out: Vec<String> = statements(doc)
        .iter()
        .filter(|s| is_allow(s))
        .filter_map(|s| match s.get("Principal") {
            Some(p @ Value::Object(_)) => Some(string_list(p.get("AWS"))),
            _ => None,
        })
        .flatten()
        .filter_map(|p| account_id_from_arn(p).or_else(|| twelve_digit_account(p)))
        .filter(|a| a != own_account)
        .collect();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wildcards_match_like_iam_does() {
        assert!(wildcard_match("*", "iam:PassRole"));
        assert!(wildcard_match("iam:*", "iam:PassRole"));
        assert!(wildcard_match("IAM:pass*", "iam:PassRole"));
        assert!(wildcard_match("iam:?assRole", "iam:PassRole"));
        assert!(!wildcard_match("iam:Get*", "iam:PassRole"));
        assert!(!wildcard_match("s3:*", "iam:PassRole"));
        assert!(wildcard_match("*:*", "kms:Decrypt"));
    }

    #[test]
    fn full_admin_is_star_on_star_only() {
        let admin = json!({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]});
        assert!(grants_full_admin(&admin));
        let scoped = json!({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::b"}]});
        assert!(!grants_full_admin(&scoped));
        let deny = json!({"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}});
        assert!(!grants_full_admin(&deny));
    }

    #[test]
    fn not_action_grants_what_it_does_not_list() {
        let doc =
            json!({"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]});
        assert!(allows(&doc, "kms:Decrypt", true));
        assert!(!allows(&doc, "iam:PassRole", true));
        assert!(allows_decrypt_on_all_kms_keys(&doc));
    }

    #[test]
    fn an_unconditional_deny_takes_the_grant_back() {
        let doc = json!({"Statement": [
            {"Effect": "Allow", "Action": "iam:*", "Resource": "*"},
            {"Effect": "Deny", "Action": "iam:CreatePolicyVersion", "Resource": "*"}
        ]});
        assert!(!allows(&doc, "iam:CreatePolicyVersion", false));
        assert!(allows(&doc, "iam:CreateAccessKey", false));
        let paths = privilege_escalation_paths(&doc);
        assert!(!paths.contains(&"iam:CreatePolicyVersion".to_string()));
        assert!(paths.contains(&"iam:CreateAccessKey".to_string()));
    }

    #[test]
    fn escalation_needs_every_action_of_a_path() {
        let pass_only =
            json!({"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]});
        assert!(privilege_escalation_paths(&pass_only).is_empty());
        let pass_and_run = json!({"Statement": [
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
            {"Effect": "Allow", "Action": ["ec2:RunInstances"], "Resource": "*"}
        ]});
        assert_eq!(
            privilege_escalation_paths(&pass_and_run),
            vec!["iam:PassRole+ec2:RunInstances".to_string()]
        );
    }

    #[test]
    fn decrypt_on_all_keys_needs_a_wildcard_resource() {
        let all =
            json!({"Statement": [{"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}]});
        assert!(allows_decrypt_on_all_kms_keys(&all));
        let all_arn = json!({"Statement": [{"Effect": "Allow", "Action": "kms:*",
            "Resource": "arn:aws:kms:*:111122223333:key/*"}]});
        assert!(allows_decrypt_on_all_kms_keys(&all_arn));
        let one = json!({"Statement": [{"Effect": "Allow", "Action": "kms:Decrypt",
            "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"}]});
        assert!(!allows_decrypt_on_all_kms_keys(&one));
    }

    #[test]
    fn service_wildcards_and_full_service_grants() {
        let doc = json!({"Statement": [
            {"Effect": "Allow", "Action": ["s3:*", "kms:Decrypt"], "Resource": "*"},
            {"Effect": "Allow", "Action": "KMS:*", "Resource": "arn:aws:kms:us-east-1:111122223333:key/k"}
        ]});
        assert_eq!(service_wildcard_actions(&doc), vec!["kms:*", "s3:*"]);
        assert!(allows_full_service(&doc, "kms"));
        assert!(!allows_full_service(&doc, "cloudtrail"));
        assert!(has_wildcard_resource(&doc));
    }

    /// The default key policy and a public one, as the AWS KMS developer guide
    /// shows them (https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html).
    #[test]
    fn public_and_cross_account_resource_policies() {
        let default = json!({"Version": "2012-10-17", "Id": "key-default-1", "Statement": [{
            "Sid": "Enable IAM User Permissions", "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
            "Action": "kms:*", "Resource": "*"}]});
        assert!(!is_public(&default));
        assert!(foreign_accounts(&default, "111122223333").is_empty());

        let public = json!({"Statement": [{"Effect": "Allow", "Principal": "*",
            "Action": "kms:Decrypt", "Resource": "*"}]});
        assert!(is_public(&public));

        let scoped = json!({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
            "Action": "kms:Decrypt", "Resource": "*",
            "Condition": {"StringEquals": {"kms:CallerAccount": "111122223333"}}}]});
        assert!(!is_public(&scoped));

        let star_condition = json!({"Statement": [{"Effect": "Allow", "Principal": "*",
            "Action": "kms:Decrypt", "Resource": "*",
            "Condition": {"StringLike": {"aws:PrincipalArn": "*"}}}]});
        assert!(is_public(&star_condition));

        let shared = json!({"Statement": [{"Effect": "Allow",
            "Principal": {"AWS": ["arn:aws:iam::444455556666:root", "111122223333", "444455556666"]},
            "Action": "kms:Decrypt", "Resource": "*"}]});
        assert_eq!(
            foreign_accounts(&shared, "111122223333"),
            vec!["444455556666"]
        );
    }
}
