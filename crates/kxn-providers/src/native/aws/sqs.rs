//! SQS queues: encryption and access policy. Native `awsJson1.0` API
//! (`sqs.<region>.amazonaws.com`), whose GetQueueAttributes returns the
//! effective policy and both encryption modes.

use futures::stream::{self, StreamExt, TryStreamExt};

use super::prelude::*;
use super::respolicy::{parse_policy, policy_denies_insecure_transport, policy_is_public};

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("sqs_queue", |p, _| {
    Box::pin(p.gather_sqs_queues())
})];

const SQS: Service = Service {
    env_id: "SQS",
    signing_name: "sqs",
    host: Host::Regional("sqs"),
};

fn queue_object(url: &str, attrs: &Value) -> Option<Value> {
    let s = |k: &str| {
        attrs
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let arn = attrs.get("QueueArn").and_then(|v| v.as_str())?;
    let kms = s("KmsMasterKeyId");
    // `SqsManagedSseEnabled` is returned for every queue since SSE-SQS became
    // the default (2022); absent means an older answer without it: not SSE-SQS.
    let sse_sqs = attrs
        .get("SqsManagedSseEnabled")
        .and_then(as_bool)
        .unwrap_or(false);
    let policy = parse_policy(&s("Policy"));
    Some(json!({
        "arn": arn,
        "url": url,
        "name": arn.rsplit(':').next().unwrap_or(arn),
        "kms_master_key_id": kms,
        "sqs_managed_sse_enabled": sse_sqs,
        "encrypted": !kms.is_empty() || sse_sqs,
        "policy_public": policy.as_ref().is_some_and(policy_is_public),
        "policy_denies_insecure_transport": policy
            .as_ref()
            .is_some_and(|p| policy_denies_insecure_transport(p, "sqs")),
        "has_dead_letter_queue": !s("RedrivePolicy").is_empty(),
    }))
}

impl AwsProvider {
    async fn gather_sqs_queues(&self) -> Result<Vec<Value>, ProviderError> {
        let mut urls: Vec<String> = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut body = json!({ "MaxResults": 1000 });
            if let Some(t) = &token {
                body["NextToken"] = json!(t);
            }
            let page = self
                .json_call(&SQS, "1.0", "AmazonSQS.ListQueues", &body)
                .await?;
            urls.extend(
                page.get("QueueUrls")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|u| u.as_str().map(String::from)),
            );
            token = page
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                break;
            }
        }
        let rows: Vec<Option<Value>> = stream::iter(urls)
            .map(|url| async move {
                let answer = self
                    .json_call(
                        &SQS,
                        "1.0",
                        "AmazonSQS.GetQueueAttributes",
                        &json!({ "QueueUrl": url, "AttributeNames": ["All"] }),
                    )
                    .await?;
                Ok::<_, ProviderError>(queue_object(
                    &url,
                    answer.get("Attributes").unwrap_or(&Value::Null),
                ))
            })
            .buffer_unordered(self.concurrency)
            .try_collect()
            .await?;
        let mut kept: Vec<Value> = rows.into_iter().flatten().collect();
        kept.sort_by(|a, b| a["arn"].as_str().cmp(&b["arn"].as_str()));
        Ok(kept)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GetQueueAttributes response, as in the SQS API reference:
    /// https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueAttributes.html
    #[test]
    fn reads_documented_queue_attributes() {
        let attrs = json!({
            "QueueArn": "arn:aws:sqs:us-east-1:555555555555:MyQueue",
            "SqsManagedSseEnabled": "true",
            "Policy": "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"sqs:SendMessage\",\"Resource\":\"arn:aws:sqs:us-east-1:555555555555:MyQueue\"}]}"
        });
        let q = queue_object(
            "https://sqs.us-east-1.amazonaws.com/555555555555/MyQueue",
            &attrs,
        )
        .unwrap();
        assert_eq!(q["name"], json!("MyQueue"));
        assert_eq!(q["encrypted"], json!(true));
        assert_eq!(q["kms_master_key_id"], json!(""));
        assert_eq!(q["policy_public"], json!(true));
        assert_eq!(q["has_dead_letter_queue"], json!(false));
        assert!(queue_object("u", &json!({})).is_none());
    }
}
