//! EKS clusters, through the EKS REST API (`ListClusters` +
//! `DescribeCluster`).
//!
//! API reference: <https://docs.aws.amazon.com/eks/latest/APIReference/>.

use super::prelude::*;

const EKS: Service = Service {
    env_id: "EKS",
    signing_name: "eks",
    host: Host::Regional("eks"),
};

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("eks_cluster", |p, _| {
    Box::pin(p.gather_eks_clusters())
})];

/// The five control plane log types EKS can send to CloudWatch Logs.
const LOG_TYPES: &[&str] = &[
    "api",
    "audit",
    "authenticator",
    "controllerManager",
    "scheduler",
];

/// One `DescribeCluster` `cluster` body.
fn normalize_eks_cluster(c: &Value) -> Option<Value> {
    // DescribeCluster always returns resourcesVpcConfig, so its presence is the
    // signal that we hold a complete cluster body; only then is an absent
    // `logging` safely read as "no log type enabled".
    let vpc = c.get("resourcesVpcConfig")?;
    let endpoint_public_access = as_bool(vpc.get("endpointPublicAccess")?)?;
    let endpoint_private_access = vpc
        .get("endpointPrivateAccess")
        .and_then(as_bool)
        .unwrap_or(false);
    let public_cidrs: Vec<&str> = vpc
        .get("publicAccessCidrs")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();

    let mut enabled_log_types: Vec<Value> = c
        .pointer("/logging/clusterLogging")
        .and_then(|v| v.as_array())
        .map(|groups| {
            groups
                .iter()
                .filter(|g| g.get("enabled").and_then(as_bool) == Some(true))
                .flat_map(|g| {
                    g.get("types")
                        .and_then(|t| t.as_array())
                        .cloned()
                        .unwrap_or_default()
                })
                .collect()
        })
        .unwrap_or_default();
    enabled_log_types.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    enabled_log_types.dedup();
    let all_logs = LOG_TYPES
        .iter()
        .all(|t| enabled_log_types.iter().any(|e| e.as_str() == Some(t)));

    // The rule tests `encryption_config DIFFERENT ""`, so "no envelope
    // encryption" has to be the empty string rather than an empty array: `[]`
    // is different from `""` and would silently pass.
    let encryption_config = match c.get("encryptionConfig").and_then(|v| v.as_array()) {
        Some(cfg) if !cfg.is_empty() => Value::Array(cfg.clone()),
        _ => Value::String(String::new()),
    };

    Some(json!({
        "name": c.get("name").cloned().unwrap_or(Value::Null),
        "version": c.get("version").cloned().unwrap_or(Value::Null),
        "endpoint_public_access": endpoint_public_access,
        "endpoint_private_access": endpoint_private_access,
        "public_access_cidrs": public_cidrs,
        // Public endpoint reachable from any address.
        "public_endpoint_unrestricted": endpoint_public_access
            && (public_cidrs.is_empty() || public_cidrs.contains(&"0.0.0.0/0")),
        "enabled_cluster_log_types": enabled_log_types,
        "all_control_plane_logs_enabled": all_logs,
        "encryption_config": encryption_config,
    }))
}

impl AwsProvider {
    async fn eks_get(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Value, ProviderError> {
        let text = self.rest_call(&EKS, "GET", path, query).await?;
        serde_json::from_str(&text)
            .map_err(|e| ProviderError::Api(format!("EKS GET {path}: invalid JSON: {e}")))
    }

    async fn gather_eks_clusters(&self) -> Result<Vec<Value>, ProviderError> {
        let mut names: Vec<String> = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("maxResults".to_string(), "100".to_string())];
            if let Some(t) = &token {
                query.push(("nextToken".to_string(), t.clone()));
            }
            let page = self.eks_get("/clusters", &query).await?;
            names.extend(
                page.get("clusters")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str().map(String::from)),
            );
            token = page
                .get("nextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                break;
            }
        }
        let rows = self
            .fan_out(names, |name| async move {
                let answer = self.eks_get(&format!("/clusters/{name}"), &[]).await?;
                let row = answer.get("cluster").and_then(normalize_eks_cluster);
                if row.is_none() {
                    tracing::warn!(cluster = %name, "AWS: incomplete EKS DescribeCluster answer; not scored");
                }
                Ok::<_, ProviderError>(row)
            })
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `DescribeCluster` response body as in
    /// <https://docs.aws.amazon.com/eks/latest/APIReference/API_DescribeCluster.html>.
    #[test]
    fn normalizes_an_eks_cluster() {
        let c = normalize_eks_cluster(&json!({
            "name": "prod",
            "version": "1.31",
            "resourcesVpcConfig": {
                "endpointPublicAccess": false,
                "endpointPrivateAccess": true,
                "subnetIds": ["subnet-a", "subnet-b"],
                "publicAccessCidrs": ["0.0.0.0/0"]
            },
            "logging": { "clusterLogging": [
                { "types": ["api", "audit"], "enabled": true },
                { "types": ["authenticator", "controllerManager", "scheduler"], "enabled": false }
            ]},
            "encryptionConfig": [
                { "provider": { "keyArn": "arn:aws:kms:eu-west-3:123456789012:key/abc" },
                  "resources": ["secrets"] }
            ]
        }))
        .unwrap();
        assert_eq!(c["endpoint_public_access"], json!(false));
        assert_eq!(c["public_endpoint_unrestricted"], json!(false));
        assert_eq!(c["enabled_cluster_log_types"], json!(["api", "audit"]));
        assert_eq!(c["all_control_plane_logs_enabled"], json!(false));
        assert_ne!(c["encryption_config"], json!(""));
    }

    /// `encryption_config` has to be the empty string when there is none: the
    /// rule tests `DIFFERENT ""`, and an empty array would quietly satisfy it.
    #[test]
    fn a_cluster_without_envelope_encryption_reports_an_empty_string() {
        let c = normalize_eks_cluster(&json!({
            "name": "c",
            "resourcesVpcConfig": { "endpointPublicAccess": true, "publicAccessCidrs": ["0.0.0.0/0"] },
            "logging": { "clusterLogging": [ { "types": ["api", "audit", "authenticator",
                "controllerManager", "scheduler"], "enabled": true } ] }
        }))
        .unwrap();
        assert_eq!(c["encryption_config"], json!(""));
        assert_eq!(c["public_endpoint_unrestricted"], json!(true));
        assert_eq!(c["all_control_plane_logs_enabled"], json!(true));
        assert!(normalize_eks_cluster(&json!({ "name": "partial" })).is_none());
    }
}
