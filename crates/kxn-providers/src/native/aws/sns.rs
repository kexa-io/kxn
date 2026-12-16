//! SNS topics: encryption, access policy and plain-HTTP subscriptions.
//! Native Query API (`sns.<region>.amazonaws.com`, version 2010-03-31): the
//! CloudFormation read has neither the effective policy nor subscriptions.

use futures::stream::{self, StreamExt, TryStreamExt};

use super::prelude::*;
use super::respolicy::{parse_policy, policy_denies_insecure_transport, policy_is_public};

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("sns_topic", |p, _| {
    Box::pin(p.gather_sns_topics())
})];

const SNS: Service = Service {
    env_id: "SNS",
    signing_name: "sns",
    host: Host::Regional("sns"),
};
const VERSION: &str = "2010-03-31";

/// `<Attributes><entry><key>…</key><value>…</value></entry>…</Attributes>`.
fn attribute_map(attributes: Option<&Value>) -> HashMap<String, String> {
    repeated(attributes, "entry")
        .into_iter()
        .filter_map(|e| {
            Some((
                e.get("key")?.as_str()?.to_string(),
                e.get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
            ))
        })
        .collect()
}

fn topic_object(arn: &str, attrs: &HashMap<String, String>, protocols: &[String]) -> Value {
    let policy = attrs.get("Policy").and_then(|p| parse_policy(p));
    let kms = attrs.get("KmsMasterKeyId").cloned().unwrap_or_default();
    json!({
        "arn": arn,
        "name": arn.rsplit(':').next().unwrap_or(arn),
        // GetTopicAttributes returns KmsMasterKeyId only for an encrypted topic.
        "kms_master_key_id": kms,
        "encrypted": !kms.is_empty(),
        "policy_public": policy.as_ref().is_some_and(policy_is_public),
        "policy_denies_insecure_transport": policy
            .as_ref()
            .is_some_and(|p| policy_denies_insecure_transport(p, "sns")),
        "subscription_count": protocols.len(),
        "http_subscription_count": protocols.iter().filter(|p| p.as_str() == "http").count(),
    })
}

impl AwsProvider {
    /// Every page of a `NextToken`-paginated SNS listing: the `member`s of
    /// `/<action>Result/<list>`.
    async fn sns_list(
        &self,
        action: &str,
        list: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut p = params.to_vec();
            if let Some(t) = &token {
                p.push(("NextToken", t.clone()));
            }
            let doc = self.query_call(&SNS, VERSION, action, &p).await?;
            let result = doc.get(format!("{action}Result"));
            out.extend(
                members(result.and_then(|r| r.get(list)))
                    .into_iter()
                    .cloned(),
            );
            token = result
                .and_then(|r| r.get("NextToken"))
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_sns_topics(&self) -> Result<Vec<Value>, ProviderError> {
        let topics = self.sns_list("ListTopics", "Topics", &[]).await?;
        let arns: Vec<String> = topics
            .iter()
            .filter_map(|t| t.get("TopicArn").and_then(|v| v.as_str()).map(String::from))
            .collect();
        let mut rows: Vec<Value> = stream::iter(arns)
            .map(|arn| async move {
                let doc = self
                    .query_call(
                        &SNS,
                        VERSION,
                        "GetTopicAttributes",
                        &[("TopicArn", arn.clone())],
                    )
                    .await?;
                let attrs = attribute_map(doc.pointer("/GetTopicAttributesResult/Attributes"));
                let subs = self
                    .sns_list(
                        "ListSubscriptionsByTopic",
                        "Subscriptions",
                        &[("TopicArn", arn.clone())],
                    )
                    .await?;
                let protocols: Vec<String> = subs
                    .iter()
                    .filter_map(|s| s.get("Protocol").and_then(|v| v.as_str()).map(String::from))
                    .collect();
                Ok::<_, ProviderError>(topic_object(&arn, &attrs, &protocols))
            })
            .buffer_unordered(self.concurrency)
            .try_collect()
            .await?;
        rows.sort_by(|a, b| a["arn"].as_str().cmp(&b["arn"].as_str()));
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GetTopicAttributes response shape from the SNS API reference:
    /// https://docs.aws.amazon.com/sns/latest/api/API_GetTopicAttributes.html
    #[test]
    fn reads_documented_topic_attributes() {
        let doc = parse_xml(
            r#"<GetTopicAttributesResponse xmlns="https://sns.amazonaws.com/doc/2010-03-31/">
  <GetTopicAttributesResult><Attributes>
    <entry><key>Owner</key><value>123456789012</value></entry>
    <entry><key>Policy</key><value>{"Version":"2008-10-17","Id":"us-east-1/698519295917/test__default_policy_ID","Statement":[{"Effect":"Allow","Sid":"us-east-1/698519295917/test__default_statement_ID","Principal":{"AWS":"*"},"Action":["SNS:GetTopicAttributes","SNS:Publish"],"Resource":"arn:aws:sns:us-east-1:698519295917:test","Condition":{"StringLike":{"AWS:SourceOwner":"698519295917"}}}]}</value></entry>
    <entry><key>TopicArn</key><value>arn:aws:sns:us-east-1:123456789012:My-Topic</value></entry>
  </Attributes></GetTopicAttributesResult>
</GetTopicAttributesResponse>"#,
        )
        .unwrap();
        let attrs = attribute_map(doc.pointer("/GetTopicAttributesResult/Attributes"));
        let t = topic_object(
            "arn:aws:sns:us-east-1:123456789012:My-Topic",
            &attrs,
            &["https".into(), "http".into()],
        );
        assert_eq!(t["name"], json!("My-Topic"));
        // The default policy pins AWS:SourceOwner, so it is not public.
        assert_eq!(t["policy_public"], json!(false));
        assert_eq!(t["encrypted"], json!(false));
        assert_eq!(t["kms_master_key_id"], json!(""));
        assert_eq!(t["http_subscription_count"], json!(1));
    }
}
