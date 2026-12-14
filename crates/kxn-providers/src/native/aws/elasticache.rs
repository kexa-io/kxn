//! ElastiCache: cache clusters and replication groups (Redis OSS / Valkey /
//! Memcached). Native Query API (`elasticache.<region>.amazonaws.com`,
//! version 2015-02-02).

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_elasticache_cluster", |p, _| {
        Box::pin(p.gather_elasticache_clusters())
    }),
    AwsObject::native("aws_elasticache_replication_group", |p, _| {
        Box::pin(p.gather_elasticache_replication_groups())
    }),
];

const ELASTICACHE: Service = Service {
    env_id: "ELASTICACHE",
    signing_name: "elasticache",
    host: Host::Regional("elasticache"),
};
const VERSION: &str = "2015-02-02";

/// The `tag` elements of a list. AWS names them after the type
/// (`<CacheCluster>`, `<Cluster>`); some emulators answer `<member>` or
/// `<item>`, which are read the same way.
fn list_items<'a>(list: Option<&'a Value>, tag: &str) -> Vec<&'a Value> {
    ["", "member", "item"]
        .iter()
        .map(|t| repeated(list, if t.is_empty() { tag } else { t }))
        .find(|v| !v.is_empty())
        .unwrap_or_default()
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

/// Log delivery configurations that are active.
fn active_log_types(v: &Value) -> Vec<String> {
    list_items(
        v.get("LogDeliveryConfigurations"),
        "LogDeliveryConfiguration",
    )
    .into_iter()
    .filter(|l| text(l, "Status") == "active")
    .map(|l| text(l, "LogType"))
    .collect()
}

/// One `<CacheCluster>`. The encryption flags are returned for every engine
/// (false for Memcached at rest); AutoMinorVersionUpgrade likewise.
fn cluster_object(c: &Value) -> Option<Value> {
    let engine = text(c, "Engine");
    // Replication group ids are lower case, so the literal `None` some
    // emulators print for "no group" cannot be one.
    let group = Some(text(c, "ReplicationGroupId")).filter(|g| !g.is_empty() && g != "None");
    let flag = |k: &str| c.get(k).and_then(as_bool);
    Some(json!({
        "id": text(c, "CacheClusterId"),
        "arn": text(c, "ARN"),
        "engine": engine,
        "engine_version": text(c, "EngineVersion"),
        "node_type": text(c, "CacheNodeType"),
        // Members of a replication group take encryption, AUTH and backups
        // from the group.
        "in_replication_group": group.is_some(),
        "replication_group_id": group.unwrap_or_default(),
        "redis": engine == "redis" || engine == "valkey",
        "auto_minor_version_upgrade": flag("AutoMinorVersionUpgrade")?,
        "at_rest_encryption_enabled": flag("AtRestEncryptionEnabled").unwrap_or(false),
        "transit_encryption_enabled": flag("TransitEncryptionEnabled").unwrap_or(false),
        "auth_token_enabled": flag("AuthTokenEnabled").unwrap_or(false),
        // Memcached has no snapshots; absent there means 0.
        "snapshot_retention_limit": c.get("SnapshotRetentionLimit").and_then(as_u64).unwrap_or(0),
        "cache_subnet_group": text(c, "CacheSubnetGroupName"),
        "uses_default_subnet_group": text(c, "CacheSubnetGroupName") == "default",
        "active_log_types": active_log_types(c),
    }))
}

/// One `<ReplicationGroup>`.
fn replication_group_object(g: &Value) -> Option<Value> {
    let flag = |k: &str| g.get(k).and_then(as_bool);
    Some(json!({
        "id": text(g, "ReplicationGroupId"),
        "arn": text(g, "ARN"),
        "engine": text(g, "Engine"),
        "at_rest_encryption_enabled": flag("AtRestEncryptionEnabled")?,
        "transit_encryption_enabled": flag("TransitEncryptionEnabled")?,
        "auth_token_enabled": flag("AuthTokenEnabled").unwrap_or(false),
        // RBAC user groups are the other way to require authentication.
        "user_group_count": members(g.get("UserGroupIds")).len(),
        "kms_key_id": text(g, "KmsKeyId"),
        "automatic_failover_enabled": text(g, "AutomaticFailover") == "enabled",
        "multi_az_enabled": text(g, "MultiAZ") == "enabled",
        "snapshot_retention_limit": g.get("SnapshotRetentionLimit").and_then(as_u64).unwrap_or(0),
        "auto_minor_version_upgrade": flag("AutoMinorVersionUpgrade").unwrap_or(true),
        "active_log_types": active_log_types(g),
    }))
}

impl AwsProvider {
    async fn elasticache_describe(
        &self,
        action: &str,
        list: &str,
        tag: &str,
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut p = vec![("MaxRecords", "100".to_string())];
            if let Some(m) = &marker {
                p.push(("Marker", m.clone()));
            }
            let doc = self.query_call(&ELASTICACHE, VERSION, action, &p).await?;
            let result = doc
                .get(format!("{action}Result"))
                .cloned()
                .unwrap_or(Value::Null);
            out.extend(list_items(result.get(list), tag).into_iter().cloned());
            marker = result
                .get("Marker")
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .map(String::from);
            if marker.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_elasticache_clusters(&self) -> Result<Vec<Value>, ProviderError> {
        let raw = self
            .elasticache_describe("DescribeCacheClusters", "CacheClusters", "CacheCluster")
            .await?;
        Ok(raw.iter().filter_map(cluster_object).collect())
    }

    async fn gather_elasticache_replication_groups(&self) -> Result<Vec<Value>, ProviderError> {
        let raw = self
            .elasticache_describe(
                "DescribeReplicationGroups",
                "ReplicationGroups",
                "ReplicationGroup",
            )
            .await?;
        Ok(raw.iter().filter_map(replication_group_object).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeReplicationGroups example of the ElastiCache API reference:
    /// https://docs.aws.amazon.com/AmazonElastiCache/latest/APIReference/API_DescribeReplicationGroups.html
    #[test]
    fn reads_a_documented_replication_group() {
        let doc = parse_xml(r#"<DescribeReplicationGroupsResponse xmlns="http://elasticache.amazonaws.com/doc/2015-02-02/">
  <DescribeReplicationGroupsResult><ReplicationGroups><ReplicationGroup>
    <ReplicationGroupId>my-redis-primary</ReplicationGroupId>
    <Status>available</Status>
    <AutomaticFailover>enabled</AutomaticFailover>
    <MultiAZ>enabled</MultiAZ>
    <SnapshotRetentionLimit>0</SnapshotRetentionLimit>
    <AtRestEncryptionEnabled>false</AtRestEncryptionEnabled>
    <TransitEncryptionEnabled>true</TransitEncryptionEnabled>
    <AuthTokenEnabled>true</AuthTokenEnabled>
    <LogDeliveryConfigurations><LogDeliveryConfiguration><LogType>slow-log</LogType><Status>active</Status></LogDeliveryConfiguration></LogDeliveryConfigurations>
  </ReplicationGroup></ReplicationGroups></DescribeReplicationGroupsResult>
</DescribeReplicationGroupsResponse>"#).unwrap();
        let g = doc
            .pointer("/DescribeReplicationGroupsResult/ReplicationGroups/ReplicationGroup")
            .unwrap();
        let g = replication_group_object(g).unwrap();
        assert_eq!(g["at_rest_encryption_enabled"], json!(false));
        assert_eq!(g["transit_encryption_enabled"], json!(true));
        assert_eq!(g["automatic_failover_enabled"], json!(true));
        assert_eq!(g["snapshot_retention_limit"], json!(0));
        assert_eq!(g["active_log_types"], json!(["slow-log"]));
        assert!(replication_group_object(&json!({"ReplicationGroupId": "x"})).is_none());
    }

    #[test]
    fn list_items_reads_typed_member_and_item_lists() {
        let typed = json!({"CacheCluster": [{"CacheClusterId": "a"}, {"CacheClusterId": "b"}]});
        assert_eq!(list_items(Some(&typed), "CacheCluster").len(), 2);
        let member = json!({"member": {"CacheClusterId": "a", "ReplicationGroupId": "None",
            "AutoMinorVersionUpgrade": "true", "Engine": "redis"}});
        let items = list_items(Some(&member), "CacheCluster");
        assert_eq!(items.len(), 1);
        assert_eq!(
            cluster_object(items[0]).unwrap()["in_replication_group"],
            json!(false)
        );
    }

    #[test]
    fn reads_a_cache_cluster() {
        let c = cluster_object(&json!({"CacheClusterId": "m1", "Engine": "memcached",
            "AutoMinorVersionUpgrade": "true", "CacheSubnetGroupName": "default"}))
        .unwrap();
        assert_eq!(c["redis"], json!(false));
        assert_eq!(c["uses_default_subnet_group"], json!(true));
        assert_eq!(c["snapshot_retention_limit"], json!(0));
        assert!(cluster_object(&json!({"CacheClusterId": "m1"})).is_none());
    }
}
