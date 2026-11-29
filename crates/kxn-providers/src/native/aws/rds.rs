//! RDS: DB instances, DB clusters (Aurora, Multi-AZ DB clusters, and the
//! Neptune and DocumentDB clusters the same API lists) and manual snapshots
//! with their sharing. Native Query API (`rds.<region>.amazonaws.com`,
//! version 2014-10-31): CloudFormation does not return snapshot attributes.

use futures::stream::{self, StreamExt, TryStreamExt};

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("rds_cluster", |p, _| Box::pin(p.gather_rds_clusters())),
    AwsObject::native("rds_instance", |p, _| Box::pin(p.gather_rds_instances())),
    AwsObject::native("aws_rds_snapshot", |p, _| {
        Box::pin(p.gather_rds_snapshots())
    }),
];

const RDS: Service = Service {
    env_id: "RDS",
    signing_name: "rds",
    host: Host::Regional("rds"),
};
const VERSION: &str = "2014-10-31";

/// Default port of each engine family (RDS.23 asks for another one).
fn default_port(engine: &str) -> Option<u64> {
    let e = engine.to_ascii_lowercase();
    if e.contains("postgres") {
        Some(5432)
    } else if e.contains("mysql") || e.contains("mariadb") {
        Some(3306)
    } else if e.starts_with("oracle") {
        Some(1521)
    } else if e.starts_with("sqlserver") {
        Some(1433)
    } else if e.starts_with("db2") {
        Some(50000)
    } else {
        None
    }
}

/// Master user names the RDS console proposes (RDS.24/RDS.25).
fn is_default_admin(user: &str) -> bool {
    matches!(
        user.to_ascii_lowercase().as_str(),
        "admin" | "postgres" | "root" | "master" | "administrator" | "sa"
    )
}

/// `<EnabledCloudwatchLogsExports><member>…</member></…>`.
fn log_exports(v: &Value) -> Vec<String> {
    members(v.get("EnabledCloudwatchLogsExports"))
        .into_iter()
        .filter_map(|m| m.as_str().map(String::from))
        .collect()
}

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

fn flag(v: &Value, key: &str) -> Option<bool> {
    as_bool(v.get(key)?)
}

fn uses_default_port(port: Option<u64>, engine: &str) -> bool {
    matches!((port, default_port(engine)), (Some(p), Some(d)) if p == d)
}

/// One `<DBInstance>`. Every boolean a rule reads is returned by
/// DescribeDBInstances for every engine; an instance missing one is dropped
/// rather than scored on a guess.
fn instance_object(db: &Value) -> Option<Value> {
    let engine = text(db, "Engine");
    let port = db
        .pointer("/Endpoint/Port")
        .and_then(as_u64)
        .or_else(|| db.get("DbInstancePort").and_then(as_u64).filter(|p| *p > 0));
    let master = text(db, "MasterUsername");
    let cluster = text(db, "DBClusterIdentifier");
    let exports = log_exports(db);
    Some(json!({
        "id": text(db, "DBInstanceIdentifier"),
        "arn": text(db, "DBInstanceArn"),
        "engine": engine,
        "engine_version": text(db, "EngineVersion"),
        "instance_class": text(db, "DBInstanceClass"),
        "cluster_id": cluster,
        // Aurora and Multi-AZ DB cluster members take encryption, backups,
        // deletion protection and IAM authentication from their cluster.
        "cluster_member": !cluster.is_empty(),
        "storage_encrypted": flag(db, "StorageEncrypted")?,
        "kms_key_id": text(db, "KmsKeyId"),
        "publicly_accessible": flag(db, "PubliclyAccessible")?,
        "multi_az": flag(db, "MultiAZ")?,
        "backup_retention_period": db.get("BackupRetentionPeriod").and_then(as_u64)?,
        "deletion_protection": flag(db, "DeletionProtection")?,
        "auto_minor_version_upgrade": flag(db, "AutoMinorVersionUpgrade")?,
        "iam_database_authentication_enabled": flag(db, "IAMDatabaseAuthenticationEnabled")?,
        // Absent from the answer when off (DescribeDBInstances omits false
        // optional flags on some engines); documented default false / 0.
        "copy_tags_to_snapshot": flag(db, "CopyTagsToSnapshot").unwrap_or(false),
        "monitoring_interval": db.get("MonitoringInterval").and_then(as_u64).unwrap_or(0),
        "performance_insights_enabled": flag(db, "PerformanceInsightsEnabled").unwrap_or(false),
        "enabled_cloudwatch_logs_exports": exports,
        "cloudwatch_logs_exports_count": exports.len(),
        "ca_certificate": text(db, "CACertificateIdentifier"),
        "port": port,
        "uses_default_port": uses_default_port(port, &engine),
        "master_username": master,
        "default_master_username": is_default_admin(&master),
        "status": text(db, "DBInstanceStatus"),
    }))
}

/// One `<DBCluster>`.
fn cluster_object(c: &Value) -> Option<Value> {
    let engine = text(c, "Engine");
    let master = text(c, "MasterUsername");
    let port = c.get("Port").and_then(as_u64);
    let exports = log_exports(c);
    Some(json!({
        "id": text(c, "DBClusterIdentifier"),
        "arn": text(c, "DBClusterArn"),
        "engine": engine,
        "engine_mode": text(c, "EngineMode"),
        "engine_version": text(c, "EngineVersion"),
        "aurora": engine.starts_with("aurora"),
        "storage_encrypted": flag(c, "StorageEncrypted")?,
        "kms_key_id": text(c, "KmsKeyId"),
        "deletion_protection": flag(c, "DeletionProtection")?,
        "multi_az": flag(c, "MultiAZ")?,
        "backup_retention_period": c.get("BackupRetentionPeriod").and_then(as_u64)?,
        "iam_database_authentication_enabled": flag(c, "IAMDatabaseAuthenticationEnabled").unwrap_or(false),
        "copy_tags_to_snapshot": flag(c, "CopyTagsToSnapshot").unwrap_or(false),
        "enabled_cloudwatch_logs_exports": exports,
        "cloudwatch_logs_exports_count": exports.len(),
        // Returned for Multi-AZ DB clusters only; Aurora clusters have no
        // such setting (their instances do).
        "publicly_accessible": flag(c, "PubliclyAccessible").unwrap_or(false),
        "auto_minor_version_upgrade": flag(c, "AutoMinorVersionUpgrade").unwrap_or(true),
        // Absent or 0: backtracking is off (Aurora MySQL only).
        "backtrack_window": c.get("BacktrackWindow").and_then(as_u64).unwrap_or(0),
        "member_count": repeated(c.get("DBClusterMembers"), "DBClusterMember").len(),
        "port": port,
        "uses_default_port": uses_default_port(port, &engine),
        "master_username": master,
        "default_master_username": is_default_admin(&master),
        "status": text(c, "Status"),
    }))
}

/// `restore` attribute values (`all` means public), from a
/// `DBSnapshotAttributesResult` or `DBClusterSnapshotAttributesResult`.
fn snapshot_shared_with(attributes: &Value) -> Vec<String> {
    let (list, tag) = match attributes.get("DBSnapshotAttributes") {
        Some(l) => (Some(l), "DBSnapshotAttribute"),
        None => (
            attributes.get("DBClusterSnapshotAttributes"),
            "DBClusterSnapshotAttribute",
        ),
    };
    repeated(list, tag)
        .into_iter()
        .filter(|a| a.get("AttributeName").and_then(|v| v.as_str()) == Some("restore"))
        .flat_map(|a| repeated(a.get("AttributeValues"), "AttributeValue"))
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

fn snapshot_object(kind: &str, s: &Value, shared_with: Vec<String>) -> Option<Value> {
    let (id_key, source_key, enc_key) = if kind == "instance" {
        ("DBSnapshotIdentifier", "DBInstanceIdentifier", "Encrypted")
    } else {
        (
            "DBClusterSnapshotIdentifier",
            "DBClusterIdentifier",
            "StorageEncrypted",
        )
    };
    Some(json!({
        "id": text(s, id_key),
        "kind": kind,
        "source": text(s, source_key),
        "snapshot_type": text(s, "SnapshotType"),
        "encrypted": flag(s, enc_key)?,
        "public": shared_with.iter().any(|a| a == "all"),
        "shared_with": shared_with,
    }))
}

impl AwsProvider {
    /// Every page of one Describe call, `Marker`-paginated: the `tag`
    /// elements under `/<Action>Result/<list>`.
    async fn rds_describe(
        &self,
        action: &str,
        list: &str,
        tag: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut p: Vec<(&str, String)> = params.to_vec();
            p.push(("MaxRecords", "100".to_string()));
            if let Some(m) = &marker {
                p.push(("Marker", m.clone()));
            }
            let doc = self.query_call(&RDS, VERSION, action, &p).await?;
            let result = doc
                .get(format!("{action}Result"))
                .cloned()
                .unwrap_or(Value::Null);
            out.extend(repeated(result.get(list), tag).into_iter().cloned());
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

    async fn gather_rds_instances(&self) -> Result<Vec<Value>, ProviderError> {
        let raw = self
            .rds_describe("DescribeDBInstances", "DBInstances", "DBInstance", &[])
            .await?;
        Ok(keep_complete("rds_instance", &raw, instance_object))
    }

    async fn gather_rds_clusters(&self) -> Result<Vec<Value>, ProviderError> {
        let raw = self
            .rds_describe("DescribeDBClusters", "DBClusters", "DBCluster", &[])
            .await?;
        Ok(keep_complete("rds_cluster", &raw, cluster_object))
    }

    /// Manual snapshots only: automated snapshots cannot be shared, and
    /// sharing one means copying it into a manual one first.
    async fn gather_rds_snapshots(&self) -> Result<Vec<Value>, ProviderError> {
        let manual = [("SnapshotType", "manual".to_string())];
        let instance = self
            .rds_describe("DescribeDBSnapshots", "DBSnapshots", "DBSnapshot", &manual)
            .await?;
        let cluster = self
            .rds_describe(
                "DescribeDBClusterSnapshots",
                "DBClusterSnapshots",
                "DBClusterSnapshot",
                &manual,
            )
            .await?;

        let jobs = instance
            .into_iter()
            .map(|s| (true, s))
            .chain(cluster.into_iter().map(|s| (false, s)));
        let rows: Vec<Option<Value>> = stream::iter(jobs)
            .map(|(is_instance, s)| async move {
                let kind = if is_instance { "instance" } else { "cluster" };
                let (action, id_key) = if is_instance {
                    ("DescribeDBSnapshotAttributes", "DBSnapshotIdentifier")
                } else {
                    (
                        "DescribeDBClusterSnapshotAttributes",
                        "DBClusterSnapshotIdentifier",
                    )
                };
                let doc = self
                    .query_call(&RDS, VERSION, action, &[(id_key, text(&s, id_key))])
                    .await?;
                // DescribeDBSnapshotAttributes → DBSnapshotAttributesResult.
                let attrs = doc
                    .pointer(&format!(
                        "/{action}Result/{}Result",
                        &action["Describe".len()..]
                    ))
                    .cloned()
                    .unwrap_or(Value::Null);
                Ok::<_, ProviderError>(snapshot_object(kind, &s, snapshot_shared_with(&attrs)))
            })
            .buffer_unordered(self.concurrency)
            .try_collect()
            .await?;
        Ok(keep_complete_rows("aws_rds_snapshot", rows))
    }
}

fn keep_complete(object: &str, raw: &[Value], shape: fn(&Value) -> Option<Value>) -> Vec<Value> {
    keep_complete_rows(object, raw.iter().map(shape).collect())
}

fn keep_complete_rows(object: &str, rows: Vec<Option<Value>>) -> Vec<Value> {
    let total = rows.len();
    let kept: Vec<Value> = rows.into_iter().flatten().collect();
    if kept.len() < total {
        tracing::warn!(
            object,
            dropped = total - kept.len(),
            "AWS: dropped RDS resources without every field the rules read"
        );
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed from the DescribeDBInstances example of the RDS API reference:
    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBInstances.html
    const INSTANCES: &str = r#"<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
  <DescribeDBInstancesResult><DBInstances>
    <DBInstance>
      <DBInstanceIdentifier>mydbinstance</DBInstanceIdentifier>
      <DBInstanceArn>arn:aws:rds:us-west-2:123456789012:db:mydbinstance</DBInstanceArn>
      <Engine>mysql</Engine><EngineVersion>8.0.35</EngineVersion>
      <DBInstanceClass>db.m5.large</DBInstanceClass>
      <Endpoint><Port>3306</Port><Address>mydbinstance.c.us-west-2.rds.amazonaws.com</Address></Endpoint>
      <MasterUsername>admin</MasterUsername>
      <StorageEncrypted>false</StorageEncrypted>
      <PubliclyAccessible>true</PubliclyAccessible>
      <MultiAZ>false</MultiAZ>
      <BackupRetentionPeriod>7</BackupRetentionPeriod>
      <DeletionProtection>false</DeletionProtection>
      <AutoMinorVersionUpgrade>true</AutoMinorVersionUpgrade>
      <IAMDatabaseAuthenticationEnabled>false</IAMDatabaseAuthenticationEnabled>
      <MonitoringInterval>0</MonitoringInterval>
      <CopyTagsToSnapshot>false</CopyTagsToSnapshot>
      <EnabledCloudwatchLogsExports><member>error</member><member>slowquery</member></EnabledCloudwatchLogsExports>
      <DBInstanceStatus>available</DBInstanceStatus>
    </DBInstance>
  </DBInstances></DescribeDBInstancesResult>
</DescribeDBInstancesResponse>"#;

    fn first_instance() -> Value {
        parse_xml(INSTANCES)
            .unwrap()
            .pointer("/DescribeDBInstancesResult/DBInstances/DBInstance")
            .unwrap()
            .clone()
    }

    #[test]
    fn reads_a_documented_db_instance() {
        let db = instance_object(&first_instance()).unwrap();
        assert_eq!(db["publicly_accessible"], json!(true));
        assert_eq!(db["storage_encrypted"], json!(false));
        assert_eq!(db["backup_retention_period"], json!(7));
        assert_eq!(db["cloudwatch_logs_exports_count"], json!(2));
        assert_eq!(db["uses_default_port"], json!(true));
        assert_eq!(db["default_master_username"], json!(true));
        assert_eq!(db["cluster_member"], json!(false));
        assert_eq!(db["id"], json!("mydbinstance"));
    }

    #[test]
    fn an_instance_without_a_boolean_the_rules_read_is_dropped() {
        let mut db = first_instance();
        db.as_object_mut().unwrap().remove("DeletionProtection");
        assert!(instance_object(&db).is_none());
    }

    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBSnapshotAttributes.html
    #[test]
    fn a_snapshot_restorable_by_all_is_public() {
        let doc = parse_xml(
            r#"<DescribeDBSnapshotAttributesResponse><DescribeDBSnapshotAttributesResult>
            <DBSnapshotAttributesResult><DBSnapshotIdentifier>manual-snapshot1</DBSnapshotIdentifier>
            <DBSnapshotAttributes><DBSnapshotAttribute><AttributeName>restore</AttributeName>
            <AttributeValues><AttributeValue>all</AttributeValue><AttributeValue>123451234512</AttributeValue></AttributeValues>
            </DBSnapshotAttribute></DBSnapshotAttributes></DBSnapshotAttributesResult>
            </DescribeDBSnapshotAttributesResult></DescribeDBSnapshotAttributesResponse>"#,
        )
        .unwrap();
        let attrs = doc
            .pointer("/DescribeDBSnapshotAttributesResult/DBSnapshotAttributesResult")
            .unwrap();
        let shared = snapshot_shared_with(attrs);
        assert_eq!(shared, vec!["all", "123451234512"]);
        let snap = snapshot_object(
            "instance",
            &json!({"DBSnapshotIdentifier": "manual-snapshot1", "Encrypted": "true",
                    "SnapshotType": "manual"}),
            shared,
        )
        .unwrap();
        assert_eq!(snap["public"], json!(true));
        assert_eq!(snap["encrypted"], json!(true));
    }

    #[test]
    fn reads_an_aurora_cluster() {
        let c = cluster_object(&json!({
            "DBClusterIdentifier": "aurora-1", "Engine": "aurora-postgresql",
            "StorageEncrypted": "true", "DeletionProtection": "false",
            "IAMDatabaseAuthenticationEnabled": "true", "MultiAZ": "true",
            "BackupRetentionPeriod": "1", "Port": "5432", "MasterUsername": "app",
            "DBClusterMembers": {"DBClusterMember": [{"DBInstanceIdentifier": "a"}, {"DBInstanceIdentifier": "b"}]}
        }))
        .unwrap();
        assert_eq!(c["aurora"], json!(true));
        assert_eq!(c["member_count"], json!(2));
        assert_eq!(c["uses_default_port"], json!(true));
        assert_eq!(c["default_master_username"], json!(false));
        assert_eq!(c["backtrack_window"], json!(0));
        assert!(cluster_object(&json!({"DBClusterIdentifier": "x"})).is_none());
    }
}
