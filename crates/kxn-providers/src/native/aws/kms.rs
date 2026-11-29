//! KMS keys, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::cloud_control(
    "kms_key",
    "AWS::KMS::Key",
    normalize_kms_key,
)];

fn normalize_kms_key(p: &Value) -> Option<Value> {
    Some(json!({
        "id": p.get("KeyId").cloned().unwrap_or(Value::Null),
        "arn": p.get("Arn").cloned().unwrap_or(Value::Null),
        "rotation_enabled": as_bool(p.get("EnableKeyRotation")?)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kms_key_without_a_rotation_answer_is_dropped() {
        assert!(normalize("kms_key", &json!({ "KeyId": "abc" })).is_none());
        let k = normalize(
            "kms_key",
            &json!({ "KeyId": "abc", "EnableKeyRotation": true }),
        )
        .unwrap();
        assert_eq!(k["rotation_enabled"], json!(true));
    }
}
