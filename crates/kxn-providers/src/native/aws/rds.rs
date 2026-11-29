//! RDS instances and Aurora clusters, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::cloud_control("rds_cluster", "AWS::RDS::DBCluster", normalize_rds_cluster),
    AwsObject::cloud_control(
        "rds_instance",
        "AWS::RDS::DBInstance",
        normalize_rds_instance,
    ),
];

fn normalize_rds_cluster(p: &Value) -> Option<Value> {
    Some(json!({
        "id": p.get("DBClusterIdentifier").cloned().unwrap_or(Value::Null),
        "storage_encrypted": as_bool(p.get("StorageEncrypted")?)?,
    }))
}

fn normalize_rds_instance(p: &Value) -> Option<Value> {
    // All six come from DescribeDBInstances, which returns each of them for
    // every engine (MonitoringInterval is 0 when enhanced monitoring is off).
    // Requiring all six means an instance is dropped, loudly, rather than
    // scored on five real fields and one guess.
    Some(json!({
        "id": p.get("DBInstanceIdentifier").cloned().unwrap_or(Value::Null),
        "storage_encrypted": as_bool(p.get("StorageEncrypted")?)?,
        "auto_minor_version_upgrade": as_bool(p.get("AutoMinorVersionUpgrade")?)?,
        "publicly_accessible": as_bool(p.get("PubliclyAccessible")?)?,
        "multi_az": as_bool(p.get("MultiAZ")?)?,
        "backup_retention_period": as_u64(p.get("BackupRetentionPeriod")?)?,
        "monitoring_interval": as_u64(p.get("MonitoringInterval")?)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_an_rds_instance() {
        let props = json!({
            "DBInstanceIdentifier": "prod-1",
            "Engine": "postgres",
            "StorageEncrypted": true,
            "AutoMinorVersionUpgrade": true,
            "PubliclyAccessible": false,
            "MultiAZ": true,
            "BackupRetentionPeriod": 7,
            "MonitoringInterval": 60
        });
        let db = normalize("rds_instance", &props).unwrap();
        assert_eq!(db["storage_encrypted"], json!(true));
        assert_eq!(db["publicly_accessible"], json!(false));
        assert_eq!(db["backup_retention_period"], json!(7));
        assert_eq!(db["monitoring_interval"], json!(60));

        // Any one of the six missing drops the instance.
        let mut short = props.clone();
        short.as_object_mut().unwrap().remove("MonitoringInterval");
        assert!(normalize("rds_instance", &short).is_none());
    }
}
