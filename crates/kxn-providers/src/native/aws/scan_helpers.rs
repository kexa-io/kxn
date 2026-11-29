//! Helpers shared by the compute, network and edge service modules: bounded
//! fan-out of per-resource reads, resource-policy publicity and a small
//! secret detector for environment variables and user data.

use std::future::Future;
use std::sync::LazyLock;

use futures::stream::{self, StreamExt, TryStreamExt};
use regex::Regex;
use serde_json::Value;

use super::AwsProvider;
use crate::error::ProviderError;

impl AwsProvider {
    /// `f` over every item, at most `concurrency` at a time, results in input
    /// order. The first error fails the whole call: a per-resource read that
    /// failed is not replaced by a guess.
    pub(super) async fn fan_out<T, R, F, Fut>(
        &self,
        items: Vec<T>,
        f: F,
    ) -> Result<Vec<R>, ProviderError>
    where
        F: Fn(T) -> Fut,
        Fut: Future<Output = Result<R, ProviderError>>,
    {
        stream::iter(items.into_iter().map(f))
            .buffered(self.concurrency)
            .try_collect()
            .await
    }
}

/// Values that are credentials whatever the variable is called.
static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", // AWS access key id
        r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        r"|\bxox[abposr]-[0-9A-Za-z-]{10,}", // Slack token
        r"|\bgh[pousr]_[0-9A-Za-z]{36}\b",   // GitHub token
        r"|\bglpat-[0-9A-Za-z_-]{20}\b",     // GitLab token
        r"|\bsk_live_[0-9A-Za-z]{24,}\b",    // Stripe secret key
    ))
    .expect("valid regex")
});

/// Variable names that announce a credential.
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:password|passwd|\bpwd\b|secret|token|api[_-]?key|private[_-]?key",
        r"|access[_-]?key|credential|ECS_ENGINE_AUTH_DATA)"
    ))
    .expect("valid regex")
});

/// `name = value` / `name: value` assignments in a script (user data).
static SECRET_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?im)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[a-z0-9_]*"#,
        r#"["']?\s*[:=]\s*["']?([^\s"'$]{8,})"#
    ))
    .expect("valid regex")
});

/// A value that is a reference to a secret store, or a placeholder, rather
/// than the secret itself.
fn is_reference(value: &str) -> bool {
    let v = value.trim();
    v.starts_with("arn:")
        || v.starts_with("{{resolve:")
        || v.starts_with("/aws/reference/secretsmanager/")
        || v.starts_with("ssm:")
        || v.starts_with("${")
        || v.starts_with("$(")
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("false")
}

/// Whether an environment variable looks like a hard-coded credential: either
/// the value has the shape of a known credential, or the name announces one
/// and the value is a literal of at least 8 characters rather than a
/// reference to Secrets Manager or Parameter Store.
///
/// This is a heuristic, like every secret scanner; it errs towards silence
/// (`DB_PASSWORD_PARAM=/prod/db` is a parameter name, not a password, and is
/// not reported because it starts with `/`… unless it has a credential shape).
pub(super) fn env_var_holds_secret(name: &str, value: &str) -> bool {
    if SECRET_VALUE.is_match(value) {
        return true;
    }
    let literal = value.trim();
    SECRET_NAME.is_match(name)
        && literal.len() >= 8
        && !literal.starts_with('/')
        && !is_reference(literal)
}

/// Names of the variables of an `{"NAME": "value"}` map that look like
/// hard-coded credentials, sorted.
pub(super) fn secret_variable_names(vars: Option<&Value>) -> Vec<String> {
    let mut names: Vec<String> = vars
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter(|(k, v)| v.as_str().is_some_and(|v| env_var_holds_secret(k, v)))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Whether a script (EC2 user data) carries a credential: a known credential
/// shape, or a `password=…`-style assignment of a literal.
pub(super) fn text_holds_secret(text: &str) -> bool {
    SECRET_VALUE.is_match(text)
        || SECRET_ASSIGNMENT
            .captures_iter(text)
            .any(|c| c.get(1).is_some_and(|v| !is_reference(v.as_str())))
}

/// User data as EC2 returns it: base64. Gzipped user data (cloud-init accepts
/// it) is not inflated and reads as no secret.
pub(super) fn user_data_holds_secret(base64: &str) -> bool {
    super::util::decode_base64(base64)
        .map(|bytes| text_holds_secret(&String::from_utf8_lossy(&bytes)))
        .unwrap_or(false)
}

/// Condition keys that pin a `"Principal": "*"` statement to known callers.
const RESTRICTING_CONDITION_KEYS: &[&str] = &[
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceowner",
    "aws:sourceorgid",
    "aws:sourceorgpaths",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:resourceaccount",
    "aws:resourceorgid",
    "aws:userid",
];

fn principal_is_everyone(principal: Option<&Value>) -> bool {
    let star = |v: &Value| match v {
        Value::String(s) => s == "*",
        Value::Array(items) => items.iter().any(|i| i.as_str() == Some("*")),
        _ => false,
    };
    match principal {
        Some(Value::String(s)) => s == "*",
        Some(Value::Object(map)) => map.get("AWS").is_some_and(star),
        _ => false,
    }
}

fn condition_restricts_caller(condition: Option<&Value>) -> bool {
    let Some(Value::Object(operators)) = condition else {
        return false;
    };
    operators.values().any(|keys| {
        keys.as_object().is_some_and(|keys| {
            keys.keys().any(|k| {
                RESTRICTING_CONDITION_KEYS
                    .iter()
                    .any(|r| k.eq_ignore_ascii_case(r))
            })
        })
    })
}

/// Whether a resource policy (already parsed) lets anyone in: an `Allow`
/// statement whose principal is `*` (or `{"AWS": "*"}`) with no condition
/// pinning the caller's account, organization, network or source resource.
pub(super) fn policy_allows_everyone(doc: &Value) -> bool {
    let statements: Vec<&Value> = match doc.get("Statement") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => Vec::new(),
    };
    statements.into_iter().any(|stmt| {
        stmt.get("Effect").and_then(|v| v.as_str()) == Some("Allow")
            && principal_is_everyone(stmt.get("Principal"))
            && !condition_restricts_caller(stmt.get("Condition"))
    })
}

/// A policy delivered as a JSON string (Lambda `GetPolicy`, EC2
/// `policyDocument`). An unparseable document is `None`, never "private".
pub(super) fn parse_policy(raw: &str) -> Option<Value> {
    serde_json::from_str(raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spots_hard_coded_credentials_in_environment_variables() {
        assert!(env_var_holds_secret("DB_PASSWORD", "s3cr3t-Passw0rd"));
        assert!(env_var_holds_secret("ANYTHING", "AKIAIOSFODNN7EXAMPLE"));
        assert!(env_var_holds_secret(
            "AWS_SECRET_ACCESS_KEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        ));
        // References to a secret store and short or boolean values are fine.
        assert!(!env_var_holds_secret(
            "DB_PASSWORD",
            "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf"
        ));
        assert!(!env_var_holds_secret(
            "DB_PASSWORD_PARAM",
            "/prod/db/password"
        ));
        assert!(!env_var_holds_secret("TOKEN_TTL", "300"));
        assert!(!env_var_holds_secret("USE_SECRET", "true"));
        assert!(!env_var_holds_secret("LOG_LEVEL", "debugging-verbose"));
        let names = secret_variable_names(Some(&json!({
            "STAGE": "prod", "API_KEY": "0123456789abcdef", "B_TOKEN": "abcdefghij"
        })));
        assert_eq!(names, vec!["API_KEY", "B_TOKEN"]);
    }

    #[test]
    fn spots_credentials_in_user_data() {
        assert!(text_holds_secret(
            "#!/bin/bash\nexport DB_PASSWORD=hunter2hunter2\n./start.sh"
        ));
        assert!(text_holds_secret(
            "aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE"
        ));
        assert!(!text_holds_secret(
            "#!/bin/bash\nyum install -y httpd\nsystemctl start httpd"
        ));
        assert!(!text_holds_secret(
            "PASSWORD=$(aws secretsmanager get-secret-value --secret-id db)"
        ));
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode("password: 'Sup3rS3cret!'");
        assert!(user_data_holds_secret(&b64));
    }

    #[test]
    fn a_star_principal_is_public_unless_a_condition_pins_the_caller() {
        let public = json!({ "Statement": [{ "Effect": "Allow", "Principal": "*",
            "Action": "lambda:InvokeFunction", "Resource": "*" }] });
        assert!(policy_allows_everyone(&public));
        let aws_star = json!({ "Statement": { "Effect": "Allow",
            "Principal": { "AWS": ["*"] }, "Action": "*" } });
        assert!(policy_allows_everyone(&aws_star));
        let pinned = json!({ "Statement": [{ "Effect": "Allow",
            "Principal": { "Service": "s3.amazonaws.com" }, "Action": "lambda:InvokeFunction" },
            { "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
              "Condition": { "ArnLike": { "AWS:SourceArn": "arn:aws:s3:::bucket" } } }] });
        assert!(!policy_allows_everyone(&pinned));
        // A function URL with AuthType NONE grants `*` on a condition that
        // pins nothing but the URL auth type: still public.
        let url = json!({ "Statement": [{ "Effect": "Allow", "Principal": "*",
            "Action": "lambda:InvokeFunctionUrl",
            "Condition": { "StringEquals": { "lambda:FunctionUrlAuthType": "NONE" } } }] });
        assert!(policy_allows_everyone(&url));
        let deny = json!({ "Statement": [{ "Effect": "Deny", "Principal": "*", "Action": "*" }] });
        assert!(!policy_allows_everyone(&deny));
    }
}
