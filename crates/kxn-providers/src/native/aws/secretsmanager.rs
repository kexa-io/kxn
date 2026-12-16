//! Secrets Manager secrets: `ListSecrets` (which carries rotation, use and
//! encryption metadata) and, per secret, `GetResourcePolicy`.
//!
//! Cloud Control could not serve this: `AWS::SecretsManager::Secret` has no
//! rotation field, rotation lives on a separate `RotationSchedule` resource.

use futures::stream::{self, StreamExt};

use super::policy::{foreign_accounts, is_public, policy_document};
use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("secrets_manager", |p, o| Box::pin(p.gather_secrets(o))),
    AwsObject::native("secretsmanager_secret", |p, o| {
        Box::pin(p.gather_secrets(o))
    }),
];

const SECRETS_MANAGER: Service = Service {
    env_id: "SECRETS_MANAGER",
    signing_name: "secretsmanager",
    host: Host::Regional("secretsmanager"),
};

/// Days after which a rotation that should have run counts as overdue: the
/// interval plus this much slack for the rotation window.
const ROTATION_GRACE_DAYS: i64 = 2;

/// A field the answer carries with a value; `null` reads as absent (Moto,
/// for one, sends `"DeletedDate": null` where AWS omits the field).
fn present(entry: &Value, key: &str) -> bool {
    entry.get(key).is_some_and(|v| !v.is_null())
}

fn epoch(v: Option<&Value>) -> Option<DateTime<Utc>> {
    let secs = v?.as_f64()?;
    DateTime::from_timestamp(secs as i64, 0)
}

/// The rotation interval in days: `AutomaticallyAfterDays`, or a
/// `rate(N days)` / `rate(N hours)` schedule. A `cron(...)` schedule has no
/// single interval and answers `None`.
fn rotation_interval_days(rules: Option<&Value>) -> Option<i64> {
    let rules = rules?;
    if let Some(days) = rules.get("AutomaticallyAfterDays").and_then(as_u64) {
        return Some(days as i64);
    }
    let expr = rules.get("ScheduleExpression")?.as_str()?.trim();
    let inner = expr.strip_prefix("rate(")?.strip_suffix(')')?;
    let mut parts = inner.split_whitespace();
    let n: i64 = parts.next()?.parse().ok()?;
    match parts.next()? {
        "day" | "days" => Some(n),
        "hour" | "hours" => Some((n + 23) / 24),
        _ => None,
    }
}

/// The AWS-managed key is used when `KmsKeyId` is absent: "If the secret is
/// encrypted with the AWS managed key aws/secretsmanager, this field is
/// omitted" (ListSecrets / SecretListEntry API reference). An explicit alias
/// to it is the same key.
fn uses_customer_managed_key(entry: &Value) -> bool {
    match entry.get("KmsKeyId").and_then(|v| v.as_str()) {
        None | Some("") => false,
        Some(k) => !k.ends_with("alias/aws/secretsmanager"),
    }
}

/// One secret, as both objects read it.
fn secret_object(
    entry: &Value,
    resource_policy: Option<&Value>,
    own_account: &str,
    now: DateTime<Utc>,
) -> Option<Value> {
    let name = entry.get("Name")?.as_str()?;
    let arn = entry.get("ARN")?.as_str()?;
    let created = epoch(entry.get("CreatedDate"));
    let enabled = entry
        .get("RotationEnabled")
        .and_then(as_bool)
        .unwrap_or(false);
    let last_rotated = epoch(entry.get("LastRotatedDate"));
    // A secret never rotated has held its value since it was created.
    let since_rotation = last_rotated.or(created).map(|t| days_between(t, now));
    let interval = rotation_interval_days(entry.get("RotationRules"));
    let status = match (enabled, interval, since_rotation) {
        (false, _, _) => "disabled",
        (true, Some(i), Some(d)) if d > i + ROTATION_GRACE_DAYS => "overdue",
        (true, Some(_), Some(_)) => "on_time",
        _ => "unknown",
    };
    // `LastAccessedDate` is rounded to the day; absent means never read.
    let last_access = epoch(entry.get("LastAccessedDate")).or(created);

    let mut obj = Map::new();
    obj.insert("name".into(), json!(name));
    obj.insert("arn".into(), json!(arn));
    obj.insert("rotation_enabled".into(), json!(enabled));
    if let Some(i) = interval {
        obj.insert("rotation_interval_days".into(), json!(i));
    }
    obj.insert("rotation_status".into(), json!(status));
    // Without a creation date neither age can be stated; the secret is
    // dropped rather than given an age of 0.
    obj.insert("days_since_rotation".into(), json!(since_rotation?));
    obj.insert(
        "days_since_last_access".into(),
        json!(last_access.map(|t| days_between(t, now))?),
    );
    obj.insert(
        "never_accessed".into(),
        json!(!present(entry, "LastAccessedDate")),
    );
    obj.insert(
        "uses_customer_managed_key".into(),
        json!(uses_customer_managed_key(entry)),
    );
    obj.insert(
        "managed_by_service".into(),
        json!(entry
            .get("OwningService")
            .and_then(|v| v.as_str())
            .is_some()),
    );
    let policy = resource_policy.and_then(policy_document);
    obj.insert(
        "policy_public".into(),
        json!(policy.as_ref().is_some_and(is_public)),
    );
    obj.insert(
        "policy_foreign_accounts".into(),
        json!(policy
            .as_ref()
            .map(|p| foreign_accounts(p, own_account))
            .unwrap_or_default()),
    );
    Some(Value::Object(obj))
}

impl AwsProvider {
    async fn secrets_call(&self, operation: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(
            &SECRETS_MANAGER,
            "1.1",
            &format!("secretsmanager.{operation}"),
            &body,
        )
        .await
    }

    async fn secrets(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("secretsmanager.secrets", || async {
            let mut listed = Vec::new();
            let mut token: Option<String> = None;
            loop {
                let mut body = json!({ "MaxResults": 100 });
                if let Some(t) = &token {
                    body["NextToken"] = json!(t);
                }
                let page = self.secrets_call("ListSecrets", body).await?;
                listed.extend(
                    page.get("SecretList")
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
                    break;
                }
            }
            let own = self.account_id().await?;
            let now = Utc::now();
            let results: Vec<Result<Option<Value>, ProviderError>> = stream::iter(listed)
                .map(|entry| {
                    let own = own.clone();
                    async move {
                        let Some(arn) = entry.get("ARN").and_then(|v| v.as_str()) else {
                            return Ok(None);
                        };
                        // Secrets scheduled for deletion are not listed by
                        // default; one that slipped through is not in use.
                        if present(&entry, "DeletedDate") {
                            return Ok(None);
                        }
                        let policy = match self
                            .secrets_call("GetResourcePolicy", json!({ "SecretId": arn }))
                            .await
                        {
                            Ok(p) => p.get("ResourcePolicy").cloned(),
                            Err(ProviderError::NotFound(_)) => return Ok(None),
                            Err(e) => return Err(e),
                        };
                        let obj = secret_object(&entry, policy.as_ref(), &own, now);
                        if obj.is_none() {
                            tracing::warn!(secret = %arn, "AWS: secret without a creation date; skipped");
                        }
                        Ok(obj)
                    }
                })
                .buffer_unordered(self.concurrency)
                .collect()
                .await;
            let mut out = Vec::new();
            for r in results {
                // A resource policy that cannot be read would hide a public
                // secret: the listing fails rather than reports it private.
                out.extend(r?);
            }
            Ok(out)
        })
        .await
    }

    async fn gather_secrets(&self, object: &str) -> Result<Vec<Value>, ProviderError> {
        let secrets = self.secrets().await?;
        Ok(match object {
            // The object of `aws-cis-secrets-rotation-enabled`.
            "secrets_manager" => secrets
                .iter()
                .map(|s| json!({ "name": s["name"], "arn": s["arn"], "rotation_enabled": s["rotation_enabled"] }))
                .collect(),
            _ => secrets.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 6, 1, 0, 0, 0).unwrap()
    }

    /// A `SecretListEntry` as the ListSecrets API reference describes it
    /// (https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_ListSecrets.html).
    fn entry() -> Value {
        json!({
            "ARN": "arn:aws:secretsmanager:us-west-2:111122223333:secret:MyTestSecret-a1b2c3",
            "Name": "MyTestSecret",
            "CreatedDate": 1_735_689_600.0,          // 2025-01-01
            "LastChangedDate": 1_746_057_600.0,
            "LastAccessedDate": 1_748_649_600.0,     // 2025-05-31
            "LastRotatedDate": 1_746_057_600.0,      // 2025-05-01
            "RotationEnabled": true,
            "RotationLambdaARN": "arn:aws:lambda:us-west-2:111122223333:function:rotate",
            "RotationRules": { "AutomaticallyAfterDays": 30 },
            "KmsKeyId": "arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
            "SecretVersionsToStages": {}
        })
    }

    #[test]
    fn reads_rotation_use_and_encryption() {
        let s = secret_object(&entry(), None, "111122223333", now()).unwrap();
        assert_eq!(s["rotation_enabled"], json!(true));
        assert_eq!(s["rotation_interval_days"], json!(30));
        assert_eq!(s["days_since_rotation"], json!(31));
        assert_eq!(s["rotation_status"], json!("on_time"));
        assert_eq!(s["days_since_last_access"], json!(1));
        assert_eq!(s["uses_customer_managed_key"], json!(true));
        assert_eq!(s["policy_public"], json!(false));

        // `null` fields read as absent.
        let mut nulls = entry();
        nulls["LastAccessedDate"] = Value::Null;
        nulls["KmsKeyId"] = Value::Null;
        let s = secret_object(&nulls, None, "111122223333", now()).unwrap();
        assert_eq!(s["never_accessed"], json!(true));
        assert_eq!(s["uses_customer_managed_key"], json!(false));
        assert!(!present(&json!({ "DeletedDate": null }), "DeletedDate"));
    }

    #[test]
    fn an_overdue_rotation_and_a_never_rotated_secret() {
        let mut e = entry();
        e["RotationRules"] = json!({ "ScheduleExpression": "rate(10 days)" });
        let s = secret_object(&e, None, "111122223333", now()).unwrap();
        assert_eq!(s["rotation_interval_days"], json!(10));
        assert_eq!(s["rotation_status"], json!("overdue"));

        let mut never = entry();
        never.as_object_mut().unwrap().remove("LastRotatedDate");
        never.as_object_mut().unwrap().remove("LastAccessedDate");
        never.as_object_mut().unwrap().remove("KmsKeyId");
        never["RotationEnabled"] = json!(false);
        let s = secret_object(&never, None, "111122223333", now()).unwrap();
        assert_eq!(s["days_since_rotation"], json!(151));
        assert_eq!(s["rotation_status"], json!("disabled"));
        assert_eq!(s["never_accessed"], json!(true));
        assert_eq!(s["days_since_last_access"], json!(151));
        // KmsKeyId omitted means aws/secretsmanager.
        assert_eq!(s["uses_customer_managed_key"], json!(false));

        let mut cron = entry();
        cron["RotationRules"] = json!({ "ScheduleExpression": "cron(0 16 1,15 * ? *)" });
        let s = secret_object(&cron, None, "111122223333", now()).unwrap();
        assert_eq!(s["rotation_status"], json!("unknown"));
    }

    /// The resource policy example of the Secrets Manager user guide, opened
    /// to everyone and to another account.
    #[test]
    fn public_and_shared_resource_policies() {
        let public = json!(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}"#
        );
        let s = secret_object(&entry(), Some(&public), "111122223333", now()).unwrap();
        assert_eq!(s["policy_public"], json!(true));

        let shared = json!(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:role/reader"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}"#
        );
        let s = secret_object(&entry(), Some(&shared), "111122223333", now()).unwrap();
        assert_eq!(s["policy_public"], json!(false));
        assert_eq!(s["policy_foreign_accounts"], json!(["444455556666"]));
    }

    #[test]
    fn a_secret_without_a_creation_date_is_dropped() {
        let mut e = entry();
        e.as_object_mut().unwrap().remove("CreatedDate");
        e.as_object_mut().unwrap().remove("LastRotatedDate");
        assert!(secret_object(&e, None, "111122223333", now()).is_none());
    }
}
