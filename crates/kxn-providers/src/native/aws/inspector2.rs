//! Amazon Inspector (v2): which scan types are activated for this account in
//! this region. Native REST-JSON API (`inspector2.<region>.amazonaws.com`).

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("aws_inspector2_region", |p, _| {
    Box::pin(p.gather_inspector2_region())
})];

const INSPECTOR2: Service = Service {
    env_id: "INSPECTOR2",
    signing_name: "inspector2",
    host: Host::Regional("inspector2"),
};

/// The caller's row of a BatchGetAccountStatus answer.
fn region_object(region: &str, account: &Value) -> Option<Value> {
    let status = |path: &str| {
        account
            .pointer(path)
            .and_then(|v| v.as_str())
            .unwrap_or("DISABLED")
            .to_string()
    };
    let overall = account.pointer("/state/status").and_then(|v| v.as_str())?;
    let on = |s: String| s == "ENABLED";
    Some(json!({
        "region": region,
        "account_id": account.get("accountId").cloned().unwrap_or(Value::Null),
        "status": overall,
        "enabled": overall == "ENABLED",
        "ec2_scanning": on(status("/resourceState/ec2/status")),
        "ecr_scanning": on(status("/resourceState/ecr/status")),
        "lambda_scanning": on(status("/resourceState/lambda/status")),
        "lambda_code_scanning": on(status("/resourceState/lambdaCode/status")),
    }))
}

impl AwsProvider {
    async fn gather_inspector2_region(&self) -> Result<Vec<Value>, ProviderError> {
        // The caller's account is named explicitly (the parameter is optional
        // and defaults to the caller, but not every implementation applies
        // the default).
        let account = self.caller_account_id().await?;
        let answer = self
            .rest_json(
                &INSPECTOR2,
                "POST",
                "/status/batch/get",
                &[],
                Some(&json!({ "accountIds": [account.as_str()] })),
            )
            .await?;
        let rows: Vec<Value> = answer
            .get("accounts")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|a| region_object(&self.region, a))
            .collect();
        if rows.is_empty() {
            // AWS always answers with the caller's row; an empty list is not
            // an answer to "is Inspector enabled", so nothing is reported.
            tracing::warn!("AWS: Inspector BatchGetAccountStatus returned no account");
        }
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BatchGetAccountStatus response shape of the Inspector API reference:
    /// https://docs.aws.amazon.com/inspector/v2/APIReference/API_BatchGetAccountStatus.html
    #[test]
    fn reads_the_account_status() {
        let a = json!({"accountId": "123456789012", "state": {"status": "ENABLED"},
            "resourceState": {"ec2": {"status": "ENABLED"}, "ecr": {"status": "DISABLED"},
                "lambda": {"status": "ENABLED"}, "lambdaCode": {"status": "DISABLED"}}});
        let r = region_object("us-east-1", &a).unwrap();
        assert_eq!(r["enabled"], json!(true));
        assert_eq!(r["ec2_scanning"], json!(true));
        assert_eq!(r["ecr_scanning"], json!(false));
        assert_eq!(r["lambda_code_scanning"], json!(false));
        assert!(region_object("us-east-1", &json!({"accountId": "1"})).is_none());
    }
}
