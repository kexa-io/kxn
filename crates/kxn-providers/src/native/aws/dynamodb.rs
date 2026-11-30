//! DynamoDB tables: point-in-time recovery, encryption key, deletion
//! protection. Native `awsJson1.0` API (`dynamodb.<region>.amazonaws.com`),
//! because PITR is only answered by DescribeContinuousBackups, and KMS
//! (`DescribeKey`) to tell a customer managed key from the AWS managed one.

use futures::stream::{self, StreamExt, TryStreamExt};

use super::prelude::*;
use super::restjson::is_aws_error;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("aws_dynamodb_table", |p, _| {
    Box::pin(p.gather_dynamodb_tables())
})];

const DYNAMODB: Service = Service {
    env_id: "DYNAMODB",
    signing_name: "dynamodb",
    host: Host::Regional("dynamodb"),
};
const KMS: Service = Service {
    env_id: "KMS",
    signing_name: "kms",
    host: Host::Regional("kms"),
};

/// `table` is DescribeTable's `Table`, `backups` DescribeContinuousBackups'
/// answer, `key_manager` the KeyManager of the table's KMS key (`CUSTOMER`
/// or `AWS`) when it uses one.
fn table_object(table: &Value, backups: &Value, key_manager: Option<&str>) -> Option<Value> {
    let pitr = backups
        .pointer("/ContinuousBackupsDescription/PointInTimeRecoveryDescription/PointInTimeRecoveryStatus")
        .and_then(|v| v.as_str())?;
    // No SSEDescription: the table uses the AWS owned key, the documented
    // default. SSEType KMS means a KMS key, AWS managed or customer managed.
    let sse = table.get("SSEDescription");
    let sse_type = sse
        .and_then(|s| s.get("SSEType"))
        .and_then(|v| v.as_str())
        .unwrap_or("AWS_OWNED");
    let kms_arn = sse
        .and_then(|s| s.get("KMSMasterKeyArn"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    Some(json!({
        "name": table.get("TableName").and_then(|v| v.as_str())?,
        "arn": table.get("TableArn").cloned().unwrap_or(Value::Null),
        "status": table.get("TableStatus").cloned().unwrap_or(Value::Null),
        "pitr_enabled": pitr == "ENABLED",
        // DescribeTable returns DeletionProtectionEnabled for every table
        // since the feature shipped (March 2023).
        "deletion_protection_enabled": as_bool(table.get("DeletionProtectionEnabled")?)?,
        "sse_type": sse_type,
        "kms_key_arn": kms_arn,
        "encrypted_with_cmk": sse_type == "KMS" && key_manager == Some("CUSTOMER"),
        "billing_mode": table
            .pointer("/BillingModeSummary/BillingMode")
            .and_then(|v| v.as_str())
            .unwrap_or("PROVISIONED"),
    }))
}

impl AwsProvider {
    async fn ddb(&self, op: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(&DYNAMODB, "1.0", &format!("DynamoDB_20120810.{op}"), &body)
            .await
    }

    /// `KeyManager` of a KMS key (`AWS` or `CUSTOMER`).
    async fn kms_key_manager(&self, key: &str) -> Result<String, ProviderError> {
        let answer = self
            .json_call(
                &KMS,
                "1.1",
                "TrentService.DescribeKey",
                &json!({ "KeyId": key }),
            )
            .await?;
        answer
            .pointer("/KeyMetadata/KeyManager")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| ProviderError::Api(format!("KMS DescribeKey {key}: no KeyManager")))
    }

    async fn gather_dynamodb_tables(&self) -> Result<Vec<Value>, ProviderError> {
        let mut names: Vec<String> = Vec::new();
        let mut start: Option<String> = None;
        loop {
            let mut body = json!({ "Limit": 100 });
            if let Some(s) = &start {
                body["ExclusiveStartTableName"] = json!(s);
            }
            let page = self.ddb("ListTables", body).await?;
            names.extend(
                page.get("TableNames")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|n| n.as_str().map(String::from)),
            );
            start = page
                .get("LastEvaluatedTableName")
                .and_then(|v| v.as_str())
                .map(String::from);
            if start.is_none() {
                break;
            }
        }

        let rows: Vec<Option<Value>> = stream::iter(names)
            .map(|name| async move {
                let table = match self.ddb("DescribeTable", json!({ "TableName": name })).await {
                    Ok(t) => t,
                    // Deleted between the listing and this read.
                    Err(e) if is_aws_error(&e, "ResourceNotFoundException") => return Ok(None),
                    Err(e) => return Err(e),
                };
                let table = table.get("Table").cloned().unwrap_or(Value::Null);
                let backups = self
                    .ddb("DescribeContinuousBackups", json!({ "TableName": name }))
                    .await?;
                let kms = table
                    .pointer("/SSEDescription/KMSMasterKeyArn")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let manager = match kms {
                    Some(k) => Some(self.kms_key_manager(&k).await?),
                    None => None,
                };
                let row = table_object(&table, &backups, manager.as_deref());
                if row.is_none() {
                    tracing::warn!(table = %name, "AWS: dropped a DynamoDB table without every field the rules read");
                }
                Ok::<_, ProviderError>(row)
            })
            .buffer_unordered(self.concurrency)
            .try_collect()
            .await?;
        let mut kept: Vec<Value> = rows.into_iter().flatten().collect();
        kept.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeTable and DescribeContinuousBackups examples of the DynamoDB
    /// API reference:
    /// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeTable.html
    /// https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_DescribeContinuousBackups.html
    #[test]
    fn reads_a_documented_table() {
        let table = json!({"TableName": "Thread", "TableStatus": "ACTIVE",
            "TableArn": "arn:aws:dynamodb:us-west-2:123456789012:table/Thread",
            "DeletionProtectionEnabled": false,
            "SSEDescription": {"Status": "ENABLED", "SSEType": "KMS",
                "KMSMasterKeyArn": "arn:aws:kms:us-west-2:123456789012:key/k"}});
        let backups = json!({"ContinuousBackupsDescription": {"ContinuousBackupsStatus": "ENABLED",
            "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}}});
        let t = table_object(&table, &backups, Some("CUSTOMER")).unwrap();
        assert_eq!(t["pitr_enabled"], json!(false));
        assert_eq!(t["encrypted_with_cmk"], json!(true));
        assert_eq!(t["deletion_protection_enabled"], json!(false));
        let t = table_object(&table, &backups, Some("AWS")).unwrap();
        assert_eq!(t["encrypted_with_cmk"], json!(false));
    }

    #[test]
    fn a_table_without_sse_description_uses_the_aws_owned_key() {
        let table = json!({"TableName": "t", "DeletionProtectionEnabled": true});
        let backups = json!({"ContinuousBackupsDescription": {
            "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "ENABLED"}}});
        let t = table_object(&table, &backups, None).unwrap();
        assert_eq!(t["sse_type"], json!("AWS_OWNED"));
        assert_eq!(t["encrypted_with_cmk"], json!(false));
        assert_eq!(t["pitr_enabled"], json!(true));
        // No PITR answer: dropped.
        assert!(table_object(&table, &json!({}), None).is_none());
    }
}
