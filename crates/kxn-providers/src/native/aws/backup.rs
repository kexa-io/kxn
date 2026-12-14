//! AWS Backup: vaults (Vault Lock, encryption key) and backup plans.
//! Native REST-JSON API (`backup.<region>.amazonaws.com`).

use super::prelude::*;
use super::restjson::segment;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_backup_vault", |p, _| {
        Box::pin(p.gather_backup_vaults())
    }),
    AwsObject::native("aws_backup_plan", |p, _| Box::pin(p.gather_backup_plans())),
    AwsObject::native("aws_backup_region", |p, _| {
        Box::pin(p.gather_backup_region())
    }),
];

const BACKUP: Service = Service {
    env_id: "BACKUP",
    signing_name: "backup",
    host: Host::Regional("backup"),
};

fn vault_object(v: &Value) -> Option<Value> {
    // ListBackupVaults returns `Locked` for every vault; MinRetentionDays only
    // for a locked one.
    Some(json!({
        "name": v.get("BackupVaultName").and_then(|x| x.as_str())?,
        "arn": v.get("BackupVaultArn").cloned().unwrap_or(Value::Null),
        "encryption_key_arn": v.get("EncryptionKeyArn").and_then(|x| x.as_str()).unwrap_or_default(),
        "locked": v.get("Locked").and_then(as_bool).unwrap_or(false),
        "min_retention_days": v.get("MinRetentionDays").and_then(as_u64).unwrap_or(0),
        "recovery_points": v.get("NumberOfRecoveryPoints").and_then(as_u64).unwrap_or(0),
    }))
}

/// One plan and its rules (GetBackupPlan `BackupPlan`).
fn plan_object(summary: &Value, plan: &Value) -> Option<Value> {
    let rules: Vec<&Value> = plan
        .get("Rules")
        .and_then(|r| r.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    // A rule without Lifecycle.DeleteAfterDays keeps recovery points forever.
    let shortest = rules
        .iter()
        .map(|r| {
            r.pointer("/Lifecycle/DeleteAfterDays")
                .and_then(as_u64)
                .unwrap_or(u64::MAX)
        })
        .min();
    Some(json!({
        "id": summary.get("BackupPlanId").and_then(|x| x.as_str())?,
        "name": summary.get("BackupPlanName").cloned().unwrap_or(Value::Null),
        "rule_count": rules.len(),
        // `null` for a plan whose rules all keep points forever or no rule.
        "shortest_retention_days": shortest.filter(|d| *d != u64::MAX),
        "keeps_forever": shortest == Some(u64::MAX),
    }))
}

impl AwsProvider {
    async fn backup_list(&self, path: &str, key: &str) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("maxResults".to_string(), "100".to_string())];
            if let Some(t) = &token {
                query.push(("nextToken".to_string(), t.clone()));
            }
            let page = self.rest_json(&BACKUP, "GET", path, &query, None).await?;
            out.extend(
                page.get(key)
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
            );
            token = page
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_backup_vaults(&self) -> Result<Vec<Value>, ProviderError> {
        let vaults = self
            .backup_list("/backup-vaults/", "BackupVaultList")
            .await?;
        Ok(vaults.iter().filter_map(vault_object).collect())
    }

    async fn gather_backup_plans(&self) -> Result<Vec<Value>, ProviderError> {
        let plans = self
            .backup_list("/backup/plans/", "BackupPlansList")
            .await?;
        let mut out = Vec::new();
        for summary in &plans {
            let Some(id) = summary.get("BackupPlanId").and_then(|v| v.as_str()) else {
                continue;
            };
            let detail = self
                .rest_json(
                    &BACKUP,
                    "GET",
                    &format!("/backup/plans/{}/", segment(id)),
                    &[],
                    None,
                )
                .await?;
            if let Some(row) =
                plan_object(summary, detail.get("BackupPlan").unwrap_or(&Value::Null))
            {
                out.push(row);
            }
        }
        Ok(out)
    }

    async fn gather_backup_region(&self) -> Result<Vec<Value>, ProviderError> {
        let plans = self
            .backup_list("/backup/plans/", "BackupPlansList")
            .await?;
        let vaults = self
            .backup_list("/backup-vaults/", "BackupVaultList")
            .await?;
        Ok(vec![json!({
            "region": self.region,
            "plan_count": plans.len(),
            "vault_count": vaults.len(),
        })])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ListBackupVaults and GetBackupPlan response shapes of the AWS Backup
    /// API reference:
    /// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_ListBackupVaults.html
    /// https://docs.aws.amazon.com/aws-backup/latest/devguide/API_GetBackupPlan.html
    #[test]
    fn reads_vaults_and_plans() {
        let v = vault_object(&json!({"BackupVaultName": "Default",
            "BackupVaultArn": "arn:aws:backup:us-east-1:123456789012:backup-vault:Default",
            "EncryptionKeyArn": "arn:aws:kms:us-east-1:123456789012:key/k",
            "NumberOfRecoveryPoints": 3, "Locked": true, "MinRetentionDays": 7}))
        .unwrap();
        assert_eq!(v["locked"], json!(true));
        assert_eq!(v["min_retention_days"], json!(7));

        let p = plan_object(
            &json!({"BackupPlanId": "p1", "BackupPlanName": "daily"}),
            &json!({"BackupPlanName": "daily", "Rules": [
                {"RuleName": "a", "Lifecycle": {"DeleteAfterDays": 35}},
                {"RuleName": "b", "Lifecycle": {"DeleteAfterDays": 7}}]}),
        )
        .unwrap();
        assert_eq!(p["shortest_retention_days"], json!(7));
        assert_eq!(p["keeps_forever"], json!(false));
        let p = plan_object(
            &json!({"BackupPlanId": "p2"}),
            &json!({"Rules": [{"RuleName": "a"}]}),
        )
        .unwrap();
        assert_eq!(p["keeps_forever"], json!(true));
        assert_eq!(p["shortest_retention_days"], Value::Null);
    }
}
