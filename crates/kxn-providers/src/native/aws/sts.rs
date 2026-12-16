//! STS: who the scan runs as (`sts:GetCallerIdentity`, which needs no
//! permission), and the account id other services compare principals with.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("aws_sts_caller_identity", |p, _| {
    Box::pin(p.gather_caller_identity())
})];

const STS_API_VERSION: &str = "2011-06-15";

/// The regional STS endpoint: the global one is a legacy, us-east-1-only
/// endpoint that AWS recommends against.
const STS: Service = Service {
    env_id: "STS",
    signing_name: "sts",
    host: Host::Regional("sts"),
};

/// `GetCallerIdentityResult` → the caller, or `None` when the answer lacks the
/// account or the ARN.
fn caller_identity(result: &Value) -> Option<Value> {
    let account = result.get("Account")?.as_str().filter(|a| !a.is_empty())?;
    let arn = result.get("Arn")?.as_str().filter(|a| !a.is_empty())?;
    Some(json!({
        "account_id": account,
        "arn": arn,
        "user_id": result.get("UserId").cloned().unwrap_or(Value::Null),
        // The root user's ARN is `arn:aws:iam::<account>:root`.
        "is_root": arn.ends_with(":root"),
    }))
}

impl AwsProvider {
    async fn caller(&self) -> Result<Arc<Value>, ProviderError> {
        self.memoized("sts.caller_identity", || async {
            let doc = self
                .query_call(&STS, STS_API_VERSION, "GetCallerIdentity", &[])
                .await?;
            doc.get("GetCallerIdentityResult")
                .and_then(caller_identity)
                .ok_or_else(|| {
                    ProviderError::Api("STS GetCallerIdentity: no account or ARN".into())
                })
        })
        .await
    }

    /// The scanned account's id.
    pub(super) async fn account_id(&self) -> Result<String, ProviderError> {
        let caller = self.caller().await?;
        caller
            .get("account_id")
            .and_then(|v| v.as_str())
            .map(String::from)
            .ok_or_else(|| ProviderError::Api("STS: no account id".into()))
    }

    async fn gather_caller_identity(&self) -> Result<Vec<Value>, ProviderError> {
        Ok(vec![(*self.caller().await?).clone()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The response of the STS API reference example
    /// (https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html).
    #[test]
    fn reads_the_caller_identity() {
        let doc = parse_xml(
            r#"<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
   <Arn>arn:aws:iam::123456789012:user/Alice</Arn>
    <UserId>AKIAI44QH8DHBEXAMPLE</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata>
    <RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId>
  </ResponseMetadata>
</GetCallerIdentityResponse>"#,
        )
        .unwrap();
        let c = caller_identity(&doc["GetCallerIdentityResult"]).unwrap();
        assert_eq!(c["account_id"], json!("123456789012"));
        assert_eq!(c["is_root"], json!(false));

        let root = caller_identity(&json!({"Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:root", "UserId": "123456789012"}))
        .unwrap();
        assert_eq!(root["is_root"], json!(true));
        assert!(caller_identity(&json!({"Arn": "arn:aws:iam::1:root"})).is_none());
    }
}
