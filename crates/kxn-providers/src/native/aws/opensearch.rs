//! OpenSearch Service (and legacy Elasticsearch) domains: encryption, network
//! exposure, fine-grained access control, logging, TLS policy, resilience.
//! Native REST-JSON API (`es.<region>.amazonaws.com`, 2021-01-01).

use super::prelude::*;
use super::respolicy::{parse_policy, policy_is_public};
use super::restjson::segment;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("aws_opensearch_domain", |p, _| {
    Box::pin(p.gather_opensearch_domains())
})];

const OPENSEARCH: Service = Service {
    env_id: "OPENSEARCH",
    signing_name: "es",
    host: Host::Regional("es"),
};

fn enabled(d: &Value, path: &str) -> bool {
    d.pointer(path).and_then(as_bool).unwrap_or(false)
}

/// One `DomainStatus`.
fn domain_object(d: &Value) -> Option<Value> {
    let name = d.get("DomainName").and_then(|v| v.as_str())?;
    // VPCOptions is returned only for a domain in a VPC; without it the
    // endpoint is reachable from the internet, guarded by its access policy.
    // A VPC domain always has subnets; VPCId is derived from them.
    let in_vpc = d
        .pointer("/VPCOptions/VPCId")
        .and_then(|v| v.as_str())
        .is_some_and(|v| !v.is_empty())
        || d.pointer("/VPCOptions/SubnetIds")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
    let policy = d
        .get("AccessPolicies")
        .and_then(|v| v.as_str())
        .and_then(parse_policy);
    let policy_public = policy.as_ref().is_some_and(policy_is_public);
    let tls = d
        .pointer("/DomainEndpointOptions/TLSSecurityPolicy")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    Some(json!({
        "name": name,
        "arn": d.get("ARN").cloned().unwrap_or(Value::Null),
        "engine_version": d.get("EngineVersion").and_then(|v| v.as_str()).unwrap_or_default(),
        "encryption_at_rest_enabled": as_bool(d.pointer("/EncryptionAtRestOptions/Enabled")?)?,
        "node_to_node_encryption_enabled": as_bool(d.pointer("/NodeToNodeEncryptionOptions/Enabled")?)?,
        "enforce_https": enabled(d, "/DomainEndpointOptions/EnforceHTTPS"),
        "tls_security_policy": tls,
        "tls_1_2_or_later": tls.contains("TLS-1-2") || tls.contains("TLS-1-3") || tls.contains("PFS"),
        "in_vpc": in_vpc,
        "policy_public": policy_public,
        "publicly_accessible": !in_vpc && policy_public,
        "fine_grained_access_control_enabled": enabled(d, "/AdvancedSecurityOptions/Enabled"),
        "audit_logs_enabled": enabled(d, "/LogPublishingOptions/AUDIT_LOGS/Enabled"),
        "application_logs_enabled": enabled(d, "/LogPublishingOptions/ES_APPLICATION_LOGS/Enabled"),
        "instance_count": d.pointer("/ClusterConfig/InstanceCount").and_then(as_u64).unwrap_or(0),
        "zone_awareness_enabled": enabled(d, "/ClusterConfig/ZoneAwarenessEnabled"),
        "dedicated_master_enabled": enabled(d, "/ClusterConfig/DedicatedMasterEnabled"),
        "dedicated_master_count": d.pointer("/ClusterConfig/DedicatedMasterCount").and_then(as_u64).unwrap_or(0),
        "update_available": enabled(d, "/ServiceSoftwareOptions/UpdateAvailable"),
    }))
}

impl AwsProvider {
    async fn gather_opensearch_domains(&self) -> Result<Vec<Value>, ProviderError> {
        let list = self
            .rest_json(&OPENSEARCH, "GET", "/2021-01-01/domain", &[], None)
            .await?;
        let names: Vec<String> = list
            .get("DomainNames")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|d| {
                d.get("DomainName")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .collect();
        let mut out = Vec::new();
        for name in names {
            let answer = self
                .rest_json(
                    &OPENSEARCH,
                    "GET",
                    &format!("/2021-01-01/opensearch/domain/{}", segment(&name)),
                    &[],
                    None,
                )
                .await?;
            match answer.get("DomainStatus").and_then(domain_object) {
                Some(row) => out.push(row),
                None => {
                    tracing::warn!(domain = %name, "AWS: dropped an OpenSearch domain without every field the rules read")
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeDomain response shape of the OpenSearch Service API reference:
    /// https://docs.aws.amazon.com/opensearch-service/latest/APIReference/API_DescribeDomain.html
    #[test]
    fn a_domain_outside_a_vpc_with_an_open_policy_is_public() {
        let d = json!({"DomainName": "logs", "ARN": "arn:aws:es:us-east-1:123456789012:domain/logs",
            "EngineVersion": "OpenSearch_2.11",
            "EncryptionAtRestOptions": {"Enabled": false},
            "NodeToNodeEncryptionOptions": {"Enabled": false},
            "DomainEndpointOptions": {"EnforceHTTPS": false, "TLSSecurityPolicy": "Policy-Min-TLS-1-0-2019-07"},
            "AccessPolicies": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"*\"},\"Action\":\"es:*\",\"Resource\":\"arn:aws:es:us-east-1:123456789012:domain/logs/*\"}]}",
            "ClusterConfig": {"InstanceCount": 1, "ZoneAwarenessEnabled": false, "DedicatedMasterEnabled": false},
            "AdvancedSecurityOptions": {"Enabled": false}});
        let row = domain_object(&d).unwrap();
        assert_eq!(row["publicly_accessible"], json!(true));
        assert_eq!(row["tls_1_2_or_later"], json!(false));
        assert_eq!(row["audit_logs_enabled"], json!(false));
        assert_eq!(row["instance_count"], json!(1));

        let mut vpc = d.clone();
        vpc["VPCOptions"] = json!({"VPCId": "vpc-1", "SubnetIds": ["subnet-1"]});
        vpc["DomainEndpointOptions"]["TLSSecurityPolicy"] = json!("Policy-Min-TLS-1-2-PFS-2023-10");
        let row = domain_object(&vpc).unwrap();
        assert_eq!(row["publicly_accessible"], json!(false));
        assert_eq!(row["tls_1_2_or_later"], json!(true));

        let mut partial = d;
        partial
            .as_object_mut()
            .unwrap()
            .remove("EncryptionAtRestOptions");
        assert!(domain_object(&partial).is_none());
    }
}
