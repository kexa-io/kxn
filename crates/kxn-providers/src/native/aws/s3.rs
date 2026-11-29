//! S3 buckets, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::cloud_control(
    "s3_bucket",
    "AWS::S3::Bucket",
    normalize_s3_bucket,
)];

fn normalize_s3_bucket(p: &Value) -> Option<Value> {
    // Since January 2023 every bucket has SSE-S3 applied by default and
    // GetBucketEncryption always returns a configuration. An absent
    // `BucketEncryption` therefore means Cloud Control did not carry it, not
    // that the bucket is unencrypted — and `""` here would flag every bucket in
    // the account. Its presence also anchors the rest of this payload as a
    // complete read.
    let sse = p
        .pointer("/BucketEncryption/ServerSideEncryptionConfiguration")
        .and_then(|v| v.as_array())
        .filter(|rules| !rules.is_empty())?;

    // GetBucketVersioning genuinely answers nothing for a bucket that was never
    // versioned, so an absent VersioningConfiguration is the answer "off".
    let versioning_enabled = p
        .pointer("/VersioningConfiguration/Status")
        .and_then(|v| v.as_str())
        == Some("Enabled");

    Some(json!({
        "name": p.get("BucketName").cloned().unwrap_or(Value::Null),
        "versioning": [{ "enabled": versioning_enabled }],
        "server_side_encryption_configuration": sse.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rules address S3 through Terraform's list-of-one shape
    /// (`versioning.0.enabled`), so the normalizer has to produce it.
    #[test]
    fn normalizes_an_s3_bucket_into_the_shape_rules_address() {
        let props = json!({
            "BucketName": "kxn-artifacts",
            "VersioningConfiguration": { "Status": "Enabled" },
            "BucketEncryption": {
                "ServerSideEncryptionConfiguration": [
                    { "ServerSideEncryptionByDefault": { "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": "arn:aws:kms:eu-west-3:123456789012:key/abc" },
                      "BucketKeyEnabled": true }
                ]
            }
        });
        let b = normalize("s3_bucket", &props).unwrap();
        assert_eq!(
            kxn_core::engine::property::get_sub_property(&b, "versioning.0.enabled"),
            Some(&json!(true))
        );
        assert_ne!(b["server_side_encryption_configuration"], json!(""));
    }

    #[test]
    fn a_never_versioned_bucket_reads_as_not_versioned() {
        let b = normalize(
            "s3_bucket",
            &json!({
                "BucketName": "b",
                "BucketEncryption": { "ServerSideEncryptionConfiguration": [
                    { "ServerSideEncryptionByDefault": { "SSEAlgorithm": "AES256" } }
                ]}
            }),
        )
        .unwrap();
        assert_eq!(
            kxn_core::engine::property::get_sub_property(&b, "versioning.0.enabled"),
            Some(&json!(false))
        );
    }

    /// Since 2023 every bucket reports an encryption configuration, so a
    /// payload without one is a partial read — and `""` there would flag the
    /// whole account.
    #[test]
    fn a_bucket_without_an_encryption_block_is_dropped() {
        assert!(normalize("s3_bucket", &json!({ "BucketName": "b" })).is_none());
    }
}
