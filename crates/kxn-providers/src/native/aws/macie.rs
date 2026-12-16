//! Amazon Macie: is it enabled in this region. Native REST-JSON API
//! (`macie2.<region>.amazonaws.com`).

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("aws_macie_region", |p, _| {
    Box::pin(p.gather_macie_region())
})];

const MACIE: Service = Service {
    env_id: "MACIE2",
    signing_name: "macie2",
    host: Host::Regional("macie2"),
};

/// GetMacieSession answers AccessDeniedException with the message "Macie is
/// not enabled" for an account that never enabled it: that one message is the
/// answer "disabled"; any other access error stays an error.
fn not_enabled(err: &ProviderError) -> bool {
    matches!(err, ProviderError::Auth(m) | ProviderError::Api(m) if m.contains("Macie is not enabled"))
}

fn region_object(region: &str, session: Option<&Value>) -> Value {
    let status = session
        .and_then(|s| s.get("status"))
        .and_then(|v| v.as_str())
        .unwrap_or("DISABLED");
    json!({
        "region": region,
        "status": status,
        "enabled": status == "ENABLED",
    })
}

impl AwsProvider {
    async fn gather_macie_region(&self) -> Result<Vec<Value>, ProviderError> {
        let session = match self
            .rest_json(&MACIE, "GET", "/macie/status", &[], None)
            .await
        {
            Ok(s) => Some(s),
            Err(e) if not_enabled(&e) => None,
            Err(e) => return Err(e),
        };
        Ok(vec![region_object(&self.region, session.as_ref())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GetMacieSession response shape of the Macie API reference:
    /// https://docs.aws.amazon.com/macie/latest/APIReference/macie.html
    #[test]
    fn reads_the_macie_session() {
        let s = json!({"createdAt": "2023-01-01T00:00:00Z", "findingPublishingFrequency": "FIFTEEN_MINUTES",
            "serviceRole": "arn:aws:iam::123456789012:role/aws-service-role/macie.amazonaws.com/AWSServiceRoleForAmazonMacie",
            "status": "PAUSED", "updatedAt": "2023-01-02T00:00:00Z"});
        assert_eq!(
            region_object("eu-west-3", Some(&s))["enabled"],
            json!(false)
        );
        assert_eq!(
            region_object("eu-west-3", None)["status"],
            json!("DISABLED")
        );
        let denied = ProviderError::Auth(
            r#"MACIE2 GET /macie/status (403 Forbidden) AccessDeniedException: {"message":"Macie is not enabled."}"#.into(),
        );
        assert!(not_enabled(&denied));
        assert!(!not_enabled(&ProviderError::Auth(
            "AccessDeniedException: no macie2:GetMacieSession".into()
        )));
    }
}
