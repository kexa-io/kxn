//! SNS topics, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::cloud_control(
    "sns_topic",
    "AWS::SNS::Topic",
    normalize_sns_topic,
)];

fn normalize_sns_topic(p: &Value) -> Option<Value> {
    // TopicArn is the primary identifier and is always in a complete read; it
    // anchors the absence of KmsMasterKeyId as "no CMK", which is what
    // GetTopicAttributes reports for an unencrypted topic.
    let arn = p.get("TopicArn").and_then(|v| v.as_str())?;
    Some(json!({
        "arn": arn,
        "name": p.get("TopicName").cloned().unwrap_or(Value::Null),
        "kms_master_key_id": p
            .get("KmsMasterKeyId")
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
    }))
}
