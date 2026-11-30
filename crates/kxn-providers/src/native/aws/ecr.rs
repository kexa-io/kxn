//! ECR repositories, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::cloud_control(
    "ecr_repository",
    "AWS::ECR::Repository",
    normalize_ecr_repository,
)];

fn normalize_ecr_repository(p: &Value) -> Option<Value> {
    // Both are always present in a complete DescribeRepositories answer — ECR
    // reports `AES256` for the default and `scanOnPush: false` when scanning is
    // off — so an absent field means the read was partial, not that the feature
    // is disabled. Writing `AES256` or `false` here would put a verdict on a
    // repository nobody looked at.
    let encryption_type = p
        .pointer("/EncryptionConfiguration/EncryptionType")
        .and_then(|v| v.as_str())?;
    let scan_on_push = as_bool(p.pointer("/ImageScanningConfiguration/ScanOnPush")?)?;
    Some(json!({
        "name": p.get("RepositoryName").cloned().unwrap_or(Value::Null),
        // The rules address these through Terraform's list-of-one shape.
        "encryption_configuration": [{ "encryption_type": encryption_type }],
        "image_scanning_configuration": [{ "scan_on_push": scan_on_push }],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_an_ecr_repository() {
        let r = normalize(
            "ecr_repository",
            &json!({
                "RepositoryName": "app",
                "ImageScanningConfiguration": { "ScanOnPush": true },
                "EncryptionConfiguration": { "EncryptionType": "KMS",
                    "KmsKey": "arn:aws:kms:eu-west-3:123456789012:key/abc" }
            }),
        )
        .unwrap();
        assert_eq!(
            kxn_core::engine::property::get_sub_property(
                &r,
                "image_scanning_configuration.0.scan_on_push"
            ),
            Some(&json!(true))
        );
        assert_eq!(
            kxn_core::engine::property::get_sub_property(
                &r,
                "encryption_configuration.0.encryption_type"
            ),
            Some(&json!("KMS"))
        );
    }
}
