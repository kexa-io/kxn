//! Redshift provisioned clusters, their audit logging, and the `require_ssl`
//! setting of the parameter groups they use. Native Query API
//! (`redshift.<region>.amazonaws.com`, version 2012-12-01).

use futures::stream::{self, StreamExt, TryStreamExt};

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_redshift_cluster", |p, _| {
        Box::pin(p.gather_redshift_clusters())
    }),
    AwsObject::native("aws_redshift_parameter_group", |p, _| {
        Box::pin(p.gather_redshift_parameter_groups())
    }),
];

const REDSHIFT: Service = Service {
    env_id: "REDSHIFT",
    signing_name: "redshift",
    host: Host::Regional("redshift"),
};
const VERSION: &str = "2012-12-01";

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

fn parameter_groups(c: &Value) -> Vec<String> {
    list_items(c.get("ClusterParameterGroups"), "ClusterParameterGroup")
        .into_iter()
        .map(|g| text(g, "ParameterGroupName"))
        .filter(|n| !n.is_empty())
        .collect()
}

/// One `<Cluster>` and its DescribeLoggingStatus answer.
fn cluster_object(c: &Value, logging: &Value) -> Option<Value> {
    let flag = |k: &str| c.get(k).and_then(as_bool);
    let master = text(c, "MasterUsername");
    Some(json!({
        "id": text(c, "ClusterIdentifier"),
        "node_type": text(c, "NodeType"),
        "encrypted": flag("Encrypted")?,
        "kms_key_id": text(c, "KmsKeyId"),
        "publicly_accessible": flag("PubliclyAccessible")?,
        "automated_snapshot_retention_period": c.get("AutomatedSnapshotRetentionPeriod").and_then(as_u64)?,
        "allow_version_upgrade": flag("AllowVersionUpgrade")?,
        "enhanced_vpc_routing": flag("EnhancedVpcRouting").unwrap_or(false),
        "master_username": master,
        "default_master_username": master.eq_ignore_ascii_case("awsuser"),
        "port": c.pointer("/Endpoint/Port").and_then(as_u64),
        "uses_default_port": c.pointer("/Endpoint/Port").and_then(as_u64) == Some(5439),
        "parameter_groups": parameter_groups(c),
        "audit_logging_enabled": as_bool(logging.get("LoggingEnabled")?)?,
    }))
}

impl AwsProvider {
    async fn redshift_pages(
        &self,
        action: &str,
        list: &str,
        tag: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut p = params.to_vec();
            if let Some(m) = &marker {
                p.push(("Marker", m.clone()));
            }
            let doc = self.query_call(&REDSHIFT, VERSION, action, &p).await?;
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

    async fn redshift_raw_clusters(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("redshift.clusters", || async {
            self.redshift_pages("DescribeClusters", "Clusters", "Cluster", &[])
                .await
        })
        .await
    }

    async fn gather_redshift_clusters(&self) -> Result<Vec<Value>, ProviderError> {
        let clusters = self.redshift_raw_clusters().await?;
        let rows: Vec<Option<Value>> = stream::iter(clusters.iter().cloned())
            .map(|c| async move {
                let logging = self
                    .query_call(
                        &REDSHIFT,
                        VERSION,
                        "DescribeLoggingStatus",
                        &[("ClusterIdentifier", text(&c, "ClusterIdentifier"))],
                    )
                    .await?;
                let logging = logging
                    .get("DescribeLoggingStatusResult")
                    .cloned()
                    .unwrap_or(Value::Null);
                Ok::<_, ProviderError>(cluster_object(&c, &logging))
            })
            .buffer_unordered(self.concurrency)
            .try_collect()
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }

    /// The parameter groups some cluster uses, with `require_ssl` (Redshift.2).
    /// `require_ssl` is read from DescribeClusterParameters, default groups
    /// included (where it is `false` and cannot be changed).
    async fn gather_redshift_parameter_groups(&self) -> Result<Vec<Value>, ProviderError> {
        let clusters = self.redshift_raw_clusters().await?;
        let mut used: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        for c in clusters.iter() {
            for g in parameter_groups(c) {
                used.entry(g)
                    .or_default()
                    .push(text(c, "ClusterIdentifier"));
            }
        }
        let mut out = Vec::new();
        for (group, users) in used {
            let params = self
                .redshift_pages(
                    "DescribeClusterParameters",
                    "Parameters",
                    "Parameter",
                    &[("ParameterGroupName", group.clone())],
                )
                .await?;
            let Some(require_ssl) = params
                .iter()
                .find(|p| text(p, "ParameterName") == "require_ssl")
                .and_then(|p| p.get("ParameterValue"))
                .and_then(as_bool)
            else {
                tracing::warn!(group, "AWS: Redshift parameter group without require_ssl");
                continue;
            };
            out.push(json!({
                "name": group,
                "used_by": users,
                "require_ssl": require_ssl,
            }));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeClusters example of the Redshift API reference:
    /// https://docs.aws.amazon.com/redshift/latest/APIReference/API_DescribeClusters.html
    #[test]
    fn reads_a_documented_cluster() {
        let doc = parse_xml(r#"<DescribeClustersResponse xmlns="http://redshift.amazonaws.com/doc/2012-12-01/">
  <DescribeClustersResult><Clusters><Cluster>
    <PendingModifiedValues/>
    <ClusterVersion>1.0</ClusterVersion>
    <VpcSecurityGroups/>
    <ClusterStatus>available</ClusterStatus>
    <NumberOfNodes>2</NumberOfNodes>
    <AutomatedSnapshotRetentionPeriod>1</AutomatedSnapshotRetentionPeriod>
    <PubliclyAccessible>false</PubliclyAccessible>
    <Encrypted>false</Encrypted>
    <DBName>dev</DBName>
    <PreferredMaintenanceWindow>sun:10:30-sun:11:00</PreferredMaintenanceWindow>
    <ClusterParameterGroups><ClusterParameterGroup><ParameterApplyStatus>in-sync</ParameterApplyStatus><ParameterGroupName>default.redshift-1.0</ParameterGroupName></ClusterParameterGroup></ClusterParameterGroups>
    <AllowVersionUpgrade>true</AllowVersionUpgrade>
    <MasterUsername>awsuser</MasterUsername>
    <Endpoint><Port>5439</Port><Address>examplecluster.cobaosmlqshn.us-east-2.redshift.amazonaws.com</Address></Endpoint>
    <NodeType>dw1.xlarge</NodeType>
    <ClusterIdentifier>examplecluster</ClusterIdentifier>
  </Cluster></Clusters></DescribeClustersResult>
</DescribeClustersResponse>"#).unwrap();
        let c = doc
            .pointer("/DescribeClustersResult/Clusters/Cluster")
            .unwrap();
        let row = cluster_object(c, &json!({"LoggingEnabled": "false"})).unwrap();
        assert_eq!(row["encrypted"], json!(false));
        assert_eq!(row["publicly_accessible"], json!(false));
        assert_eq!(row["automated_snapshot_retention_period"], json!(1));
        assert_eq!(row["default_master_username"], json!(true));
        assert_eq!(row["uses_default_port"], json!(true));
        assert_eq!(row["enhanced_vpc_routing"], json!(false));
        assert_eq!(row["audit_logging_enabled"], json!(false));
        assert_eq!(row["parameter_groups"], json!(["default.redshift-1.0"]));
        assert!(cluster_object(c, &json!({})).is_none());
    }
}
