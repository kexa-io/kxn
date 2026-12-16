//! ACM certificates: `ListCertificates` (every key type) and
//! `DescribeCertificate` per certificate.

use futures::stream::{self, StreamExt};

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("acm_certificate", |p, _| {
    Box::pin(p.gather_acm_certificates())
})];

const ACM: Service = Service {
    env_id: "ACM",
    signing_name: "acm",
    host: Host::Regional("acm"),
};

/// `ListCertificates` returns only RSA-2048 certificates unless asked for the
/// other key types (ListCertificates API reference, `Includes.keyTypes`).
const KEY_TYPES: &[&str] = &[
    "RSA_1024",
    "RSA_2048",
    "RSA_3072",
    "RSA_4096",
    "EC_prime256v1",
    "EC_secp384r1",
    "EC_secp521r1",
];

fn epoch(v: Option<&Value>) -> Option<DateTime<Utc>> {
    let secs = v?.as_f64()?;
    DateTime::from_timestamp(secs as i64, 0)
}

/// One `acm_certificate` from `DescribeCertificate`'s `Certificate`.
fn certificate_object(c: &Value, now: DateTime<Utc>) -> Option<Value> {
    let arn = c.get("CertificateArn")?.as_str()?;
    let status = c.get("Status")?.as_str()?;
    let cert_type = c.get("Type")?.as_str()?;
    let key_algorithm = c.get("KeyAlgorithm")?.as_str()?;
    let not_after = epoch(c.get("NotAfter"));
    // Issued, expired, revoked and imported certificates have a validity
    // period; one still pending validation (or that failed it) has none.
    let has_validity = not_after.is_some();
    if matches!(status, "ISSUED" | "EXPIRED") && !has_validity {
        return None;
    }

    let mut obj = Map::new();
    obj.insert("arn".into(), json!(arn));
    obj.insert(
        "domain_name".into(),
        c.get("DomainName").cloned().unwrap_or(Value::Null),
    );
    obj.insert("status".into(), json!(status));
    obj.insert("type".into(), json!(cert_type));
    // The API reference lists `RSA_2048`, its own examples and the service
    // answer `RSA-2048`; one spelling is kept.
    obj.insert(
        "key_algorithm".into(),
        json!(key_algorithm.replace('_', "-")),
    );
    obj.insert(
        "signature_algorithm".into(),
        c.get("SignatureAlgorithm").cloned().unwrap_or(json!("")),
    );
    obj.insert("has_validity".into(), json!(has_validity));
    if let Some(at) = not_after {
        obj.insert("days_to_expiry".into(), json!(days_between(now, at)));
    }
    // Transparency logging applies to publicly trusted certificates ACM
    // issues; an imported or private certificate has no such option.
    let ct = if cert_type == "AMAZON_ISSUED" {
        c.pointer("/Options/CertificateTransparencyLoggingPreference")
            .and_then(|v| v.as_str())
            // ENABLED is the documented default when no option was set.
            .unwrap_or("ENABLED")
    } else {
        "NOT_APPLICABLE"
    };
    obj.insert("transparency_logging".into(), json!(ct));
    let in_use = c
        .get("InUseBy")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());
    obj.insert("in_use".into(), json!(in_use));
    obj.insert(
        "wildcard".into(),
        json!(c
            .get("DomainName")
            .and_then(|v| v.as_str())
            .is_some_and(|d| d.starts_with("*."))),
    );
    Some(Value::Object(obj))
}

impl AwsProvider {
    async fn acm(&self, operation: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(
            &ACM,
            "1.1",
            &format!("CertificateManager.{operation}"),
            &body,
        )
        .await
    }

    async fn gather_acm_certificates(&self) -> Result<Vec<Value>, ProviderError> {
        let mut arns = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut body = json!({ "MaxItems": 1000, "Includes": { "keyTypes": KEY_TYPES } });
            if let Some(t) = &token {
                body["NextToken"] = json!(t);
            }
            let page = self.acm("ListCertificates", body).await?;
            arns.extend(
                page.get("CertificateSummaryList")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|c| c.get("CertificateArn").and_then(|v| v.as_str()))
                    .map(String::from),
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
        let now = Utc::now();
        let results: Vec<Result<Option<Value>, ProviderError>> = stream::iter(arns)
            .map(|arn| async move {
                match self.acm("DescribeCertificate", json!({ "CertificateArn": arn })).await {
                    Ok(d) => {
                        let obj = d.get("Certificate").and_then(|c| certificate_object(c, now));
                        if obj.is_none() {
                            tracing::warn!(certificate = %arn, "AWS: incomplete ACM certificate description; skipped");
                        }
                        Ok(obj)
                    }
                    // Deleted between the listing and the description.
                    Err(ProviderError::NotFound(_)) => Ok(None),
                    Err(e) => Err(e),
                }
            })
            .buffer_unordered(self.concurrency)
            .collect()
            .await;
        let mut out = Vec::new();
        for r in results {
            out.extend(r?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 6, 1, 0, 0, 0).unwrap()
    }

    /// The `Certificate` of the DescribeCertificate example in the ACM API
    /// reference (https://docs.aws.amazon.com/acm/latest/APIReference/API_DescribeCertificate.html).
    fn issued() -> Value {
        json!({
            "CertificateArn": "arn:aws:acm:us-east-1:111122223333:certificate/12345678-1234-1234-1234-123456789012",
            "CreatedAt": 1_446_835_267.0,
            "DomainName": "www.example.com",
            "DomainValidationOptions": [{ "DomainName": "www.example.com", "ValidationDomain": "www.example.com" }],
            "InUseBy": ["arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/example"],
            "IssuedAt": 1_446_835_815.0,
            "Issuer": "Amazon",
            "KeyAlgorithm": "RSA-2048",
            "NotAfter": 1_751_328_000.0,   // 2025-07-01
            "NotBefore": 1_446_768_000.0,
            "Serial": "0f:ac:b0:a3:8d:ea:65:52:2d:7d:01:3a:39:36:db:d6",
            "SignatureAlgorithm": "SHA256WITHRSA",
            "Status": "ISSUED",
            "Subject": "CN=www.example.com",
            "Type": "AMAZON_ISSUED",
            "Options": { "CertificateTransparencyLoggingPreference": "DISABLED" }
        })
    }

    #[test]
    fn reads_expiry_key_and_transparency() {
        let c = certificate_object(&issued(), now()).unwrap();
        assert_eq!(c["days_to_expiry"], json!(30));
        assert_eq!(c["key_algorithm"], json!("RSA-2048"));
        let mut weak = issued();
        weak["KeyAlgorithm"] = json!("RSA_1024");
        assert_eq!(
            certificate_object(&weak, now()).unwrap()["key_algorithm"],
            json!("RSA-1024")
        );
        assert_eq!(c["transparency_logging"], json!("DISABLED"));
        assert_eq!(c["in_use"], json!(true));
        assert_eq!(c["has_validity"], json!(true));
    }

    #[test]
    fn pending_and_imported_certificates() {
        let mut pending = issued();
        pending["Status"] = json!("PENDING_VALIDATION");
        let o = pending.as_object_mut().unwrap();
        o.remove("NotAfter");
        o.remove("Options");
        let c = certificate_object(&pending, now()).unwrap();
        assert_eq!(c["has_validity"], json!(false));
        assert!(c.get("days_to_expiry").is_none());
        assert_eq!(c["transparency_logging"], json!("ENABLED"));

        let mut imported = issued();
        imported["Type"] = json!("IMPORTED");
        let c = certificate_object(&imported, now()).unwrap();
        assert_eq!(c["transparency_logging"], json!("NOT_APPLICABLE"));

        // An issued certificate without a validity period is not readable.
        let mut broken = issued();
        broken.as_object_mut().unwrap().remove("NotAfter");
        assert!(certificate_object(&broken, now()).is_none());
    }
}
