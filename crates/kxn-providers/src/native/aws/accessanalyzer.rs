//! IAM Access Analyzer: the analyzers of the scanned region (`GET /analyzer`,
//! a REST API).

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_accessanalyzer_analyzer", |p, _| {
        Box::pin(p.gather_analyzers())
    }),
    AwsObject::native("aws_accessanalyzer_region", |p, _| {
        Box::pin(p.gather_analyzer_region())
    }),
];

const ACCESS_ANALYZER: Service = Service {
    env_id: "ACCESSANALYZER",
    signing_name: "access-analyzer",
    host: Host::Regional("access-analyzer"),
};

fn analyzer_object(a: &Value) -> Option<Value> {
    Some(json!({
        "name": a.get("name")?.as_str()?,
        "arn": a.get("arn").cloned().unwrap_or(Value::Null),
        "type": a.get("type")?.as_str()?,
        "status": a.get("status")?.as_str()?,
    }))
}

/// External-access analyzers are `ACCOUNT` and `ORGANIZATION`; the
/// `*_UNUSED_ACCESS` ones find unused permissions instead.
fn region_object(region: &str, analyzers: &[Value]) -> Value {
    let active = |pred: &dyn Fn(&str) -> bool| {
        analyzers
            .iter()
            .filter(|a| a["status"] == json!("ACTIVE"))
            .filter(|a| a["type"].as_str().is_some_and(pred))
            .count()
    };
    json!({
        "region": region,
        "active_analyzers": active(&|_| true),
        "active_external_access_analyzers": active(&|t| t == "ACCOUNT" || t == "ORGANIZATION"),
        "active_unused_access_analyzers": active(&|t| t.ends_with("_UNUSED_ACCESS")),
    })
}

impl AwsProvider {
    async fn analyzers(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("accessanalyzer.analyzers", || async {
            let mut out = Vec::new();
            let mut token: Option<String> = None;
            loop {
                let mut query = vec![("maxResults".to_string(), "100".to_string())];
                if let Some(t) = &token {
                    query.push(("nextToken".to_string(), t.clone()));
                }
                let text = self
                    .rest_call(&ACCESS_ANALYZER, "GET", "/analyzer", &query)
                    .await?;
                let page: Value = serde_json::from_str(&text).map_err(|e| {
                    ProviderError::Api(format!("Access Analyzer ListAnalyzers: invalid JSON: {e}"))
                })?;
                let list = page
                    .get("analyzers")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        ProviderError::Api(
                            "Access Analyzer ListAnalyzers: no analyzers list".into(),
                        )
                    })?;
                for a in list {
                    match analyzer_object(a) {
                        Some(o) => out.push(o),
                        None => {
                            tracing::warn!("AWS: analyzer without name, type or status; skipped")
                        }
                    }
                }
                token = page
                    .get("nextToken")
                    .and_then(|v| v.as_str())
                    .filter(|t| !t.is_empty())
                    .map(String::from);
                if token.is_none() {
                    return Ok(out);
                }
            }
        })
        .await
    }

    async fn gather_analyzers(&self) -> Result<Vec<Value>, ProviderError> {
        Ok(self.analyzers().await?.to_vec())
    }

    async fn gather_analyzer_region(&self) -> Result<Vec<Value>, ProviderError> {
        let analyzers = self.analyzers().await?;
        Ok(vec![region_object(&self.region, &analyzers)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ListAnalyzers response shape of the Access Analyzer API reference
    /// (https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_ListAnalyzers.html).
    #[test]
    fn counts_active_analyzers_by_kind() {
        let page = json!({ "analyzers": [
            { "arn": "arn:aws:access-analyzer:us-east-1:111122223333:analyzer/ext",
              "createdAt": "2024-01-01T00:00:00Z", "name": "ext", "status": "ACTIVE", "type": "ACCOUNT" },
            { "arn": "arn:aws:access-analyzer:us-east-1:111122223333:analyzer/unused",
              "createdAt": "2024-01-01T00:00:00Z", "name": "unused", "status": "ACTIVE",
              "type": "ACCOUNT_UNUSED_ACCESS",
              "configuration": { "unusedAccess": { "unusedAccessAge": 90 } } },
            { "arn": "arn:aws:access-analyzer:us-east-1:111122223333:analyzer/org",
              "createdAt": "2024-01-01T00:00:00Z", "name": "org", "status": "FAILED", "type": "ORGANIZATION",
              "statusReason": { "code": "AWS_SERVICE_ACCESS_DISABLED" } }
        ]});
        let analyzers: Vec<Value> = page["analyzers"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(analyzer_object)
            .collect();
        assert_eq!(analyzers.len(), 3);
        let r = region_object("us-east-1", &analyzers);
        assert_eq!(r["active_analyzers"], json!(2));
        assert_eq!(r["active_external_access_analyzers"], json!(1));
        assert_eq!(r["active_unused_access_analyzers"], json!(1));
        assert_eq!(
            region_object("eu-west-3", &[])["active_analyzers"],
            json!(0)
        );
        assert!(analyzer_object(&json!({ "name": "x" })).is_none());
    }
}
