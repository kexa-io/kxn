//! SQS queues, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::cloud_control(
    "sqs_queue",
    "AWS::SQS::Queue",
    normalize_sqs_queue,
)];

fn normalize_sqs_queue(p: &Value) -> Option<Value> {
    let arn = p.get("Arn").and_then(|v| v.as_str())?;
    Some(json!({
        "arn": arn,
        "name": p.get("QueueName").cloned().unwrap_or(Value::Null),
        // Note for whoever reads a finding here: the rule only looks at the
        // customer-managed key. A queue using SSE-SQS (`SqsManagedSseEnabled`)
        // is encrypted but has no KmsMasterKeyId, and will be reported.
        "kms_master_key_id": p
            .get("KmsMasterKeyId")
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_queue_and_topic_encryption() {
        let topic = normalize(
            "sns_topic",
            &json!({ "TopicArn": "arn:aws:sns:eu-west-3:123456789012:alerts",
                     "TopicName": "alerts" }),
        )
        .unwrap();
        assert_eq!(topic["kms_master_key_id"], json!(""));

        let encrypted = normalize(
            "sqs_queue",
            &json!({ "Arn": "arn:aws:sqs:eu-west-3:123456789012:q", "QueueName": "q",
                     "KmsMasterKeyId": "alias/aws/sqs" }),
        )
        .unwrap();
        assert_eq!(encrypted["kms_master_key_id"], json!("alias/aws/sqs"));
    }
}
