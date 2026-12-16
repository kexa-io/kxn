//! AWS Config: is a configuration recorder recording every resource type in
//! this region. Native `awsJson1.1` API (`config.<region>.amazonaws.com`).

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] =
    &[AwsObject::native("aws_config_recorder_region", |p, _| {
        Box::pin(p.gather_config_region())
    })];

const CONFIG: Service = Service {
    env_id: "CONFIG_SERVICE",
    signing_name: "config",
    host: Host::Regional("config"),
};

/// The region row from DescribeConfigurationRecorders and
/// DescribeConfigurationRecorderStatus. A region with no recorder is a row
/// with `recorder_count = 0`: that is the finding CIS 3.3 looks for.
fn region_object(region: &str, recorders: &Value, statuses: &Value) -> Value {
    let recorders: Vec<&Value> = recorders
        .get("ConfigurationRecorders")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let statuses: Vec<&Value> = statuses
        .get("ConfigurationRecordersStatus")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let recording = |name: &str| {
        statuses.iter().any(|s| {
            s.get("name").and_then(|v| v.as_str()) == Some(name)
                && s.get("recording") == Some(&Value::Bool(true))
                && s.get("lastStatus").and_then(|v| v.as_str()) != Some("FAILURE")
        })
    };
    let group =
        |r: &Value, k: &str| r.pointer(&format!("/recordingGroup/{k}")) == Some(&Value::Bool(true));
    let active: Vec<&&Value> = recorders
        .iter()
        .filter(|r| {
            r.get("name")
                .and_then(|v| v.as_str())
                .is_some_and(recording)
        })
        .collect();
    json!({
        "region": region,
        "recorder_count": recorders.len(),
        "recording": !active.is_empty(),
        "records_all_supported": active.iter().any(|r| group(r, "allSupported")),
        "includes_global_resource_types": active.iter().any(|r| group(r, "includeGlobalResourceTypes")),
    })
}

impl AwsProvider {
    async fn gather_config_region(&self) -> Result<Vec<Value>, ProviderError> {
        let recorders = self
            .json_call(
                &CONFIG,
                "1.1",
                "StarlingDoveService.DescribeConfigurationRecorders",
                &json!({}),
            )
            .await?;
        let statuses = self
            .json_call(
                &CONFIG,
                "1.1",
                "StarlingDoveService.DescribeConfigurationRecorderStatus",
                &json!({}),
            )
            .await?;
        Ok(vec![region_object(&self.region, &recorders, &statuses)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Response shapes of the AWS Config API reference:
    /// https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorders.html
    /// https://docs.aws.amazon.com/config/latest/APIReference/API_DescribeConfigurationRecorderStatus.html
    #[test]
    fn a_stopped_recorder_does_not_count() {
        let recorders = json!({"ConfigurationRecorders": [{"name": "default",
            "roleARN": "arn:aws:iam::123456789012:role/config-role",
            "recordingGroup": {"allSupported": true, "includeGlobalResourceTypes": true}}]});
        let stopped = json!({"ConfigurationRecordersStatus": [{"name": "default",
            "recording": false, "lastStatus": "SUCCESS"}]});
        let r = region_object("us-east-1", &recorders, &stopped);
        assert_eq!(r["recorder_count"], json!(1));
        assert_eq!(r["recording"], json!(false));
        assert_eq!(r["records_all_supported"], json!(false));
        let running = json!({"ConfigurationRecordersStatus": [{"name": "default",
            "recording": true, "lastStatus": "SUCCESS"}]});
        let r = region_object("us-east-1", &recorders, &running);
        assert_eq!(r["recording"], json!(true));
        assert_eq!(r["records_all_supported"], json!(true));
        assert_eq!(r["includes_global_resource_types"], json!(true));
        let none = region_object(
            "us-east-1",
            &json!({"ConfigurationRecorders": []}),
            &json!({}),
        );
        assert_eq!(none["recorder_count"], json!(0));
    }
}
