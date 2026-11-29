//! Reading resource-based policies (S3 bucket, SNS topic, SQS queue, EFS file
//! system, OpenSearch domain): is anyone on the internet allowed in, and is
//! plain HTTP refused?
//!
//! The test is the one AWS's own "public" evaluations and Prowler use: an
//! `Allow` statement whose principal is everyone (`"*"`, `{"AWS": "*"}`) and
//! whose `Condition` does not pin the caller to an account, an organization, a
//! VPC, a source ARN or an IP range. A condition on anything else (a time of
//! day, a TLS version) does not make the statement private.

use super::prelude::*;

/// Condition keys that restrict *who* or *from where* a statement applies to.
/// A statement with one of them (and a value other than `*`) is not public.
const RESTRICTING_KEYS: &[&str] = &[
    "aws:principalaccount",
    "aws:principalarn",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:resourceaccount",
    "aws:resourceorgid",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceip",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:sourceowner",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:userid",
    "aws:vpcsourceip",
    "elasticfilesystem:accesspointarn",
    "kms:calleraccount",
    "s3:dataaccesspointaccount",
    "s3:dataaccesspointarn",
    "sns:endpoint",
];

/// A policy given as a JSON document or as the JSON text AWS returns.
pub(super) fn parse_policy(raw: &str) -> Option<Value> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    serde_json::from_str(raw)
        .ok()
        .or_else(|| serde_json::from_str(&percent_decode(raw)).ok())
}

fn statements(doc: &Value) -> Vec<&Value> {
    match doc.get("Statement") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => Vec::new(),
    }
}

fn strings(v: Option<&Value>) -> Vec<&str> {
    match v {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect(),
        _ => Vec::new(),
    }
}

fn effect_is(stmt: &Value, effect: &str) -> bool {
    stmt.get("Effect").and_then(|v| v.as_str()) == Some(effect)
}

/// `"*"`, `{"AWS": "*"}` or `{"AWS": ["*", …]}` (also `CanonicalUser: "*"`).
fn principal_is_everyone(stmt: &Value) -> bool {
    match stmt.get("Principal") {
        Some(Value::String(s)) => s == "*",
        Some(p @ Value::Object(_)) => {
            strings(p.get("AWS")).contains(&"*") || strings(p.get("CanonicalUser")).contains(&"*")
        }
        _ => false,
    }
}

/// True when the condition block pins the caller (see [`RESTRICTING_KEYS`]).
fn condition_restricts_caller(stmt: &Value) -> bool {
    let Some(Value::Object(operators)) = stmt.get("Condition") else {
        return false;
    };
    operators.values().any(|keys| match keys {
        Value::Object(map) => map.iter().any(|(k, v)| {
            let key = k.to_ascii_lowercase();
            RESTRICTING_KEYS.contains(&key.as_str())
                && !strings(Some(v))
                    .iter()
                    .all(|value| *value == "*" || *value == "0.0.0.0/0" || *value == "::/0")
        }),
        _ => false,
    })
}

/// Some `Allow` statement lets anyone in, with no condition pinning who.
pub(super) fn policy_is_public(doc: &Value) -> bool {
    statements(doc).iter().any(|stmt| {
        effect_is(stmt, "Allow") && principal_is_everyone(stmt) && !condition_restricts_caller(stmt)
    })
}

/// Some `Deny` statement refuses every request made without TLS, for every
/// action of the service (`"*"` or `"<prefix>:*"`):
/// `{"Bool": {"aws:SecureTransport": "false"}}`, as AWS documents for S3, SNS
/// and SQS.
pub(super) fn policy_denies_insecure_transport(doc: &Value, action_prefix: &str) -> bool {
    let all_actions = format!("{action_prefix}:*");
    statements(doc).iter().any(|stmt| {
        if !effect_is(stmt, "Deny") || !principal_is_everyone(stmt) {
            return false;
        }
        let actions = strings(stmt.get("Action"));
        if !actions
            .iter()
            .any(|a| *a == "*" || a.eq_ignore_ascii_case(&all_actions))
        {
            return false;
        }
        let Some(Value::Object(operators)) = stmt.get("Condition") else {
            return false;
        };
        ["Bool", "BoolIfExists"].iter().any(|op| {
            operators
                .get(*op)
                .and_then(|m| m.as_object())
                .and_then(|m| {
                    m.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("aws:SecureTransport"))
                })
                .is_some_and(|(_, v)| match v {
                    Value::Bool(b) => !b,
                    Value::String(s) => s.eq_ignore_ascii_case("false"),
                    Value::Array(a) => a.iter().any(|x| {
                        x.as_str().is_some_and(|s| s.eq_ignore_ascii_case("false"))
                            || x == &Value::Bool(false)
                    }),
                    _ => false,
                })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_star_principal_without_condition_is_public() {
        let doc = json!({"Statement": [{"Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]});
        assert!(policy_is_public(&doc));
        let doc = json!({"Statement": {"Effect": "Allow", "Principal": {"AWS": ["*"]},
            "Action": "sqs:SendMessage"}});
        assert!(policy_is_public(&doc));
    }

    #[test]
    fn a_condition_on_the_caller_makes_it_private() {
        let doc = json!({"Statement": [{"Effect": "Allow", "Principal": "*",
            "Action": "sns:Publish",
            "Condition": {"StringEquals": {"AWS:SourceAccount": "123456789012"}}}]});
        assert!(!policy_is_public(&doc));
        // A wildcard value restricts nothing.
        let doc = json!({"Statement": [{"Effect": "Allow", "Principal": "*",
            "Action": "sns:Publish",
            "Condition": {"StringLike": {"aws:SourceArn": "*"}}}]});
        assert!(policy_is_public(&doc));
        // Nor does a condition on something other than the caller.
        let doc = json!({"Statement": [{"Effect": "Allow", "Principal": "*",
            "Action": "s3:GetObject",
            "Condition": {"NumericGreaterThan": {"s3:TlsVersion": "1.2"}}}]});
        assert!(policy_is_public(&doc));
    }

    #[test]
    fn a_named_account_principal_is_not_public() {
        let doc = json!({"Statement": [{"Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "s3:*"}]});
        assert!(!policy_is_public(&doc));
    }

    /// The statement AWS documents for S3:
    /// https://docs.aws.amazon.com/AmazonS3/latest/userguide/example-bucket-policies.html
    #[test]
    fn the_documented_secure_transport_statement_is_recognised() {
        let doc = parse_policy(
            r#"{"Version":"2012-10-17","Statement":[{"Sid":"RestrictToTLSRequestsOnly",
            "Action":"s3:*","Effect":"Deny","Resource":["arn:aws:s3:::b","arn:aws:s3:::b/*"],
            "Condition":{"Bool":{"aws:SecureTransport":"false"}},"Principal":"*"}]}"#,
        )
        .unwrap();
        assert!(policy_denies_insecure_transport(&doc, "s3"));
        assert!(!policy_denies_insecure_transport(&doc, "sqs"));
        // Denying only GetObject over HTTP leaves the rest open.
        let partial = json!({"Statement": [{"Effect": "Deny", "Principal": "*",
            "Action": "s3:GetObject",
            "Condition": {"Bool": {"aws:SecureTransport": false}}}]});
        assert!(!policy_denies_insecure_transport(&partial, "s3"));
    }
}
