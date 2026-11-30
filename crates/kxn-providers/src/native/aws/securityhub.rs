//! Security Hub: is it enabled in this region, and with which standards.
//! Native REST-JSON API (`securityhub.<region>.amazonaws.com`).

use super::prelude::*;
use super::restjson::is_aws_error;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("aws_securityhub_region", |p, _| {
    Box::pin(p.gather_securityhub_region())
})];

const SECURITYHUB: Service = Service {
    env_id: "SECURITYHUB",
    signing_name: "securityhub",
    host: Host::Regional("securityhub"),
};

/// `hub` is DescribeHub's answer, `None` when the account is not subscribed;
/// `standards` GetEnabledStandards' answer.
fn region_object(region: &str, hub: Option<&Value>, standards: &Value) -> Value {
    let ready: Vec<&str> = standards
        .get("StandardsSubscriptions")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter(|s| s.get("StandardsStatus").and_then(|v| v.as_str()) == Some("READY"))
        .filter_map(|s| s.get("StandardsArn").and_then(|v| v.as_str()))
        .collect();
    let has = |needle: &str| ready.iter().any(|a| a.contains(needle));
    json!({
        "region": region,
        "enabled": hub.is_some(),
        "hub_arn": hub.and_then(|h| h.get("HubArn")).cloned().unwrap_or(Value::Null),
        "auto_enable_controls": hub
            .and_then(|h| h.get("AutoEnableControls"))
            .and_then(as_bool)
            .unwrap_or(false),
        "enabled_standards": ready,
        "enabled_standards_count": ready.len(),
        "cis_standard_enabled": has("cis-aws-foundations-benchmark"),
        "fsbp_standard_enabled": has("aws-foundational-security-best-practices"),
    })
}

impl AwsProvider {
    async fn gather_securityhub_region(&self) -> Result<Vec<Value>, ProviderError> {
        // Documented: DescribeHub answers InvalidAccessException when the
        // account is not subscribed to Security Hub in this region.
        let hub = match self
            .rest_json(&SECURITYHUB, "GET", "/accounts", &[], None)
            .await
        {
            Ok(h) => Some(h),
            Err(e) if is_aws_error(&e, "InvalidAccessException") => None,
            Err(e) => return Err(e),
        };
        let standards = match hub {
            Some(_) => {
                self.rest_json(
                    &SECURITYHUB,
                    "POST",
                    "/standards/get",
                    &[],
                    Some(&json!({})),
                )
                .await?
            }
            None => json!({}),
        };
        Ok(vec![region_object(&self.region, hub.as_ref(), &standards)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeHub and GetEnabledStandards response shapes of the Security
    /// Hub API reference:
    /// https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_DescribeHub.html
    /// https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetEnabledStandards.html
    #[test]
    fn reads_the_hub_and_its_standards() {
        let hub = json!({"HubArn": "arn:aws:securityhub:us-west-1:123456789012:hub/default",
            "SubscribedAt": "2019-11-19T23:15:10.046Z", "AutoEnableControls": true});
        let standards = json!({"StandardsSubscriptions": [
            {"StandardsArn": "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0",
             "StandardsStatus": "READY"},
            {"StandardsArn": "arn:aws:securityhub:us-west-1::standards/aws-foundational-security-best-practices/v/1.0.0",
             "StandardsStatus": "INCOMPLETE"}]});
        let r = region_object("us-west-1", Some(&hub), &standards);
        assert_eq!(r["enabled"], json!(true));
        assert_eq!(r["cis_standard_enabled"], json!(true));
        assert_eq!(r["fsbp_standard_enabled"], json!(false));
        assert_eq!(r["enabled_standards_count"], json!(1));
        let off = region_object("us-west-1", None, &json!({}));
        assert_eq!(off["enabled"], json!(false));
        assert_eq!(off["enabled_standards_count"], json!(0));
    }
}
