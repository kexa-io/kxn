//! GuardDuty: is a detector enabled in this region, with which protection
//! plans, and are high-severity findings left open. Native REST-JSON API
//! (`guardduty.<region>.amazonaws.com`).

use super::prelude::*;
use super::restjson::segment;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_guardduty_region", |p, _| {
        Box::pin(p.gather_guardduty_region())
    }),
    AwsObject::native("aws_guardduty_findings", |p, _| {
        Box::pin(p.gather_guardduty_findings())
    }),
];

const GUARDDUTY: Service = Service {
    env_id: "GUARDDUTY",
    signing_name: "guardduty",
    host: Host::Regional("guardduty"),
};

/// Feature name → enabled, from GetDetector `features`.
fn features(detector: &Value) -> Map<String, Value> {
    detector
        .get("features")
        .and_then(|f| f.as_array())
        .into_iter()
        .flatten()
        .filter_map(|f| {
            Some((
                f.get("name")?.as_str()?.to_ascii_lowercase(),
                json!(f.get("status").and_then(|s| s.as_str()) == Some("ENABLED")),
            ))
        })
        .collect()
}

fn region_object(region: &str, detectors: &[Value]) -> Value {
    let enabled: Vec<&Value> = detectors
        .iter()
        .filter(|d| d.get("status").and_then(|s| s.as_str()) == Some("ENABLED"))
        .collect();
    let feats = enabled.first().map(|d| features(d)).unwrap_or_default();
    let feature = |name: &str| feats.get(name) == Some(&Value::Bool(true));
    json!({
        "region": region,
        "detector_count": detectors.len(),
        "enabled": !enabled.is_empty(),
        "s3_protection": feature("s3_data_events"),
        "eks_audit_logs": feature("eks_audit_logs"),
        "malware_protection": feature("ebs_malware_protection"),
        "rds_protection": feature("rds_login_events"),
        "lambda_protection": feature("lambda_network_logs"),
        "runtime_monitoring": feature("runtime_monitoring") || feature("eks_runtime_monitoring"),
        "features": Value::Object(feats.clone()),
    })
}

impl AwsProvider {
    async fn guardduty_detector_ids(&self) -> Result<Vec<String>, ProviderError> {
        let mut ids = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("maxResults".to_string(), "50".to_string())];
            if let Some(t) = &token {
                query.push(("nextToken".to_string(), t.clone()));
            }
            let page = self
                .rest_json(&GUARDDUTY, "GET", "/detector", &query, None)
                .await?;
            ids.extend(
                page.get("detectorIds")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|i| i.as_str().map(String::from)),
            );
            token = page
                .get("nextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(ids);
            }
        }
    }

    async fn gather_guardduty_region(&self) -> Result<Vec<Value>, ProviderError> {
        let mut detectors = Vec::new();
        for id in self.guardduty_detector_ids().await? {
            detectors.push(
                self.rest_json(
                    &GUARDDUTY,
                    "GET",
                    &format!("/detector/{}", segment(&id)),
                    &[],
                    None,
                )
                .await?,
            );
        }
        Ok(vec![region_object(&self.region, &detectors)])
    }

    /// Open (not archived) findings of severity 7 or more, per detector.
    async fn gather_guardduty_findings(&self) -> Result<Vec<Value>, ProviderError> {
        let criteria = json!({
            "findingCriteria": {"criterion": {
                "severity": {"gte": 7},
                "service.archived": {"eq": ["false"]}
            }},
            "maxResults": 50
        });
        let mut out = Vec::new();
        for id in self.guardduty_detector_ids().await? {
            let page = self
                .rest_json(
                    &GUARDDUTY,
                    "POST",
                    &format!("/detector/{}/findings", segment(&id)),
                    &[],
                    Some(&criteria),
                )
                .await?;
            let count = page
                .get("findingIds")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            out.push(json!({
                "detector_id": id,
                // Capped at one page (50): the rule only needs "any or none".
                "open_high_severity_findings": count,
            }));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GetDetector response shape of the GuardDuty API reference:
    /// https://docs.aws.amazon.com/guardduty/latest/APIReference/API_GetDetector.html
    #[test]
    fn reads_a_documented_detector() {
        let d = json!({"createdAt": "2023-01-01T00:00:00Z", "findingPublishingFrequency": "SIX_HOURS",
            "serviceRole": "arn:aws:iam::123456789012:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty",
            "status": "ENABLED", "features": [
                {"name": "S3_DATA_EVENTS", "status": "ENABLED"},
                {"name": "EKS_AUDIT_LOGS", "status": "DISABLED"},
                {"name": "EBS_MALWARE_PROTECTION", "status": "ENABLED"}]});
        let r = region_object("us-east-1", &[d]);
        assert_eq!(r["enabled"], json!(true));
        assert_eq!(r["s3_protection"], json!(true));
        assert_eq!(r["eks_audit_logs"], json!(false));
        assert_eq!(r["malware_protection"], json!(true));
        let none = region_object("us-east-1", &[]);
        assert_eq!(none["enabled"], json!(false));
        assert_eq!(none["detector_count"], json!(0));
    }
}
