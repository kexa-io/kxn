//! EKS clusters, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::cloud_control(
    "eks_cluster",
    "AWS::EKS::Cluster",
    normalize_eks_cluster,
)];

fn normalize_eks_cluster(p: &Value) -> Option<Value> {
    // DescribeCluster always returns resourcesVpcConfig, so its presence is the
    // signal that we hold a complete cluster body; only then is an absent
    // `Logging` safely read as "no log type enabled".
    let endpoint_public_access = as_bool(p.pointer("/ResourcesVpcConfig/EndpointPublicAccess")?)?;

    let enabled_log_types: Vec<Value> = p
        .pointer("/Logging/ClusterLogging/EnabledTypes")
        .and_then(|v| v.as_array())
        .map(|types| {
            types
                .iter()
                .filter_map(|t| t.get("Type").cloned())
                .collect()
        })
        .unwrap_or_default();

    // The rule tests `encryption_config DIFFERENT ""`, so "no envelope
    // encryption" has to be the empty string rather than an empty array: `[]`
    // is different from `""` and would silently pass.
    let encryption_config = match p.get("EncryptionConfig").and_then(|v| v.as_array()) {
        Some(cfg) if !cfg.is_empty() => Value::Array(cfg.clone()),
        _ => Value::String(String::new()),
    };

    Some(json!({
        "name": p.get("Name").cloned().unwrap_or(Value::Null),
        "endpoint_public_access": endpoint_public_access,
        "enabled_cluster_log_types": enabled_log_types,
        "encryption_config": encryption_config,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_an_eks_cluster() {
        let props = json!({
            "Name": "prod",
            "ResourcesVpcConfig": {
                "EndpointPublicAccess": false,
                "EndpointPrivateAccess": true,
                "SubnetIds": ["subnet-a", "subnet-b"]
            },
            "Logging": { "ClusterLogging": { "EnabledTypes": [
                { "Type": "api" }, { "Type": "audit" }
            ]}},
            "EncryptionConfig": [
                { "Provider": { "KeyArn": "arn:aws:kms:eu-west-3:123456789012:key/abc" },
                  "Resources": ["secrets"] }
            ]
        });
        let c = normalize("eks_cluster", &props).unwrap();
        assert_eq!(c["endpoint_public_access"], json!(false));
        assert_eq!(c["enabled_cluster_log_types"], json!(["api", "audit"]));
        assert_ne!(c["encryption_config"], json!(""));
    }

    /// `encryption_config` has to be the empty string when there is none: the
    /// rule tests `DIFFERENT ""`, and an empty array would quietly satisfy it.
    #[test]
    fn a_cluster_without_envelope_encryption_reports_an_empty_string() {
        let c = normalize(
            "eks_cluster",
            &json!({ "Name": "c", "ResourcesVpcConfig": { "EndpointPublicAccess": true } }),
        )
        .unwrap();
        assert_eq!(c["encryption_config"], json!(""));
        assert_eq!(c["enabled_cluster_log_types"], json!([]));
    }
}
