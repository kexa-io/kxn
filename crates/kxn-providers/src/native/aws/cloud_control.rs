//! Cloud Control API: list every resource of a CloudFormation type, then read
//! each one back. The source of every [`Source::CloudControl`] object.
//!
//! [`Source::CloudControl`]: super::Source::CloudControl

use futures::stream::{self, StreamExt};

use super::prelude::*;

/// `cloudcontrolapi.<region>.amazonaws.com`, `awsJson1.0`.
const CLOUD_CONTROL: Service = Service {
    env_id: "CLOUDCONTROL",
    signing_name: "cloudcontrolapi",
    host: Host::Regional("cloudcontrolapi"),
};

/// `GetResource` answers `{"ResourceDescription": {"Properties": "<json text>"}}`
/// — `Properties` is a JSON *document encoded as a string*, not an object.
fn resource_properties(response: &Value) -> Option<Value> {
    let raw = response
        .pointer("/ResourceDescription/Properties")
        .or_else(|| response.pointer("/Properties"))?;
    match raw {
        Value::String(s) => serde_json::from_str(s).ok(),
        other => Some(other.clone()),
    }
}

impl AwsProvider {
    /// One Cloud Control operation (`ListResources`, `GetResource`).
    async fn cloud_control_call(
        &self,
        operation: &str,
        body: Value,
    ) -> Result<Value, ProviderError> {
        self.json_call(
            &CLOUD_CONTROL,
            "1.0",
            &format!("CloudApiService.{operation}"),
            &body,
        )
        .await
    }

    /// Any CloudFormation type, each resource's `Properties` as Cloud Control
    /// returns them plus its `Identifier` — `kxn get aws AWS::Lambda::Function`.
    /// Nothing is normalized, so no rule reads these.
    pub(super) async fn cloud_control_raw(
        &self,
        type_name: &str,
    ) -> Result<Vec<Value>, ProviderError> {
        let resources = self.cloud_control_resources(type_name).await?;
        Ok(resources
            .iter()
            .map(|r| {
                let mut props = r.get("Properties").cloned().unwrap_or(Value::Null);
                if let (Some(obj), Some(id)) = (props.as_object_mut(), r.get("Identifier")) {
                    obj.entry("Identifier").or_insert(id.clone());
                }
                props
            })
            .collect())
    }

    /// Every resource of one CloudFormation type, fully read.
    ///
    /// `ListResources` is documented to return only the primary identifier plus
    /// whatever the list handler happens to carry, which differs per type, so
    /// each identifier is read back with `GetResource` exactly as `azure.rs`
    /// reads each ARM id back. Trusting the listing payload would give a
    /// different set of properties per resource type — the silent-hole failure
    /// mode this file exists to avoid.
    pub(super) async fn cloud_control_resources(
        &self,
        type_name: &str,
    ) -> Result<Arc<Vec<Value>>, ProviderError> {
        {
            let cache = self.cloud_control.lock().await;
            if let Some(hit) = cache.get(type_name) {
                return Ok(hit.clone());
            }
        }

        let mut identifiers: Vec<String> = Vec::new();
        let mut next_token: Option<String> = None;
        loop {
            let mut body = json!({ "TypeName": type_name, "MaxResults": 100 });
            if let Some(token) = &next_token {
                body["NextToken"] = json!(token);
            }
            let page = self.cloud_control_call("ListResources", body).await?;

            for descr in page
                .get("ResourceDescriptions")
                .and_then(|v| v.as_array())
                .map(|a| a.as_slice())
                .unwrap_or(&[])
            {
                if let Some(id) = descr.get("Identifier").and_then(|v| v.as_str()) {
                    identifiers.push(id.to_string());
                }
            }

            next_token = page
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if next_token.is_none() {
                break;
            }
        }

        let resources: Vec<Value> = stream::iter(identifiers)
            .map(|id| async move {
                let body = json!({ "TypeName": type_name, "Identifier": id });
                match self.cloud_control_call("GetResource", body).await {
                    Ok(resp) => match resource_properties(&resp) {
                        Some(props) => Some(json!({
                            "TypeName": type_name,
                            "Identifier": id,
                            "Properties": props,
                        })),
                        None => {
                            tracing::warn!(
                                resource_type = %type_name, identifier = %id,
                                "AWS: Cloud Control returned no readable Properties"
                            );
                            None
                        }
                    },
                    Err(e) => {
                        // A single unreadable resource must not fail the type:
                        // a deleting RDS instance or a cross-account KMS key is
                        // normal. It is dropped with a warning — never replaced
                        // by a placeholder that the rules would score.
                        tracing::warn!(
                            resource_type = %type_name, identifier = %id, error = %e,
                            "AWS: Cloud Control detail read failed"
                        );
                        None
                    }
                }
            })
            .buffer_unordered(self.concurrency)
            .filter_map(|r| async move { r })
            .collect()
            .await;

        let shared = Arc::new(resources);
        self.cloud_control
            .lock()
            .await
            .insert(type_name.to_string(), shared.clone());
        Ok(shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `GetResource` nests the resource body as a JSON string, exactly as the
    /// Cloud Control API reference shows it.
    #[test]
    fn reads_the_cloud_control_get_resource_envelope() {
        let response: Value = serde_json::from_str(
            r#"{
              "TypeName": "AWS::Kinesis::Stream",
              "ResourceDescription": {
                "Identifier": "MyStream",
                "Properties": "{\"StreamEncryption\":{\"EncryptionType\":\"KMS\"},\"Name\":\"MyStream\",\"RetentionPeriodHours\":168,\"ShardCount\":3}"
              }
            }"#,
        )
        .unwrap();
        let props = resource_properties(&response).expect("Properties is a JSON string");
        assert_eq!(props["Name"], json!("MyStream"));
        assert_eq!(props["ShardCount"], json!(3));
        assert_eq!(props["StreamEncryption"]["EncryptionType"], json!("KMS"));
    }

    #[test]
    fn a_get_resource_without_properties_yields_nothing() {
        let response = json!({ "TypeName": "AWS::S3::Bucket" });
        assert!(resource_properties(&response).is_none());
    }
}
