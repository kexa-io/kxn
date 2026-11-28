use anyhow::{Context, Result};
use kxn_providers::aws_sigv4::{self, Credentials, SigningRequest};
use kxn_rules::SaveConfig;

use super::{MetricRecord, ScanRecord};

/// Save scan results to AWS SNS topic.
///
/// URL format: sns://region/topic-arn
///
/// Credentials come from `Credentials::resolve()`, so any source the AWS CLI
/// supports works — a key pair in the environment, an SSO session, a profile,
/// IRSA inside a cluster.
pub async fn save(
    config: &SaveConfig,
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<()> {
    let (region, topic_arn) = parse_url(&config.url)?;
    let creds = Credentials::resolve().context("AWS credentials for SNS")?;
    let client = crate::alerts::shared_client();

    let mut events: Vec<serde_json::Value> = Vec::new();

    for r in records {
        if config.only_errors && !r.error {
            continue;
        }
        events.push(serde_json::json!({
            "type": "scan",
            "target": r.target,
            "provider": r.provider,
            "rule_name": r.rule_name,
            "level": r.level,
            "level_label": r.level_label,
            "error": r.error,
            "messages": r.messages,
            "batch_id": r.batch_id,
            "origin": config.origin,
            "timestamp": r.timestamp.to_rfc3339(),
        }));
    }

    for m in metrics {
        events.push(serde_json::json!({
            "type": "metric",
            "target": m.target,
            "provider": m.provider,
            "resource_type": m.resource_type,
            "metric_name": m.metric_name,
            "object": m.object,
            "value_num": m.value_num,
            "value_str": m.value_str,
            "timestamp": m.timestamp.to_rfc3339(),
        }));
    }

    if events.is_empty() {
        return Ok(());
    }

    let endpoint = sns_endpoint(&region);
    // The host is taken from the URL that will actually be called. The copy
    // this replaced signed the literal `sns.amazonaws.com` while sending the
    // regional Host header, so the signature could never match and every
    // publish was a 403.
    let host = aws_sigv4::host_from_url(&endpoint).map_err(|e| anyhow::anyhow!("{e}"))?;

    // One SNS message holds at most 256 KiB: the events go out as several
    // JSON arrays, each under the limit.
    for message in chunk_messages(&events)? {
        let body = format!(
            "Action=Publish&TopicArn={}&Message={}&Version=2010-03-31",
            urlencoding::encode(&topic_arn),
            urlencoding::encode(&message),
        );
        let mut headers = std::collections::BTreeMap::new();
        headers.insert(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        );

        let signed = aws_sigv4::sign(
            &creds,
            &SigningRequest {
                region: &region,
                service: "sns",
                method: "POST",
                host: &host,
                canonical_uri: "/",
                query: &[],
                headers: &headers,
                payload_sha256: &aws_sigv4::sha256_hex(body.as_bytes()),
            },
        );

        // Only the signed map: it already carries every header that was signed,
        // `content-type` included. Setting those again would duplicate them —
        // `reqwest::header` appends rather than replaces — and AWS would then
        // canonicalise `content-type: x, x` and reject the signature.
        let mut request = client.post(&endpoint).body(body);
        for (name, value) in &signed {
            request = request.header(name, value);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            let detail = response.text().await.unwrap_or_default();
            anyhow::bail!("AWS SNS error ({status}): {}", kxn_core::truncate(&detail, 400));
        }
    }

    Ok(())
}

/// `AWS_ENDPOINT_URL_SNS`, then `AWS_ENDPOINT_URL` (the variables the AWS CLI
/// and SDKs read) point the publish at an SNS-compatible endpoint such as
/// LocalStack; otherwise the regional AWS endpoint.
fn sns_endpoint(region: &str) -> String {
    ["AWS_ENDPOINT_URL_SNS", "AWS_ENDPOINT_URL"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
        .map(|e| e.trim_end_matches('/').to_string())
        .unwrap_or_else(|| format!("https://sns.{}.amazonaws.com", region))
}

/// SNS rejects a message over 256 KiB (262,144 bytes).
const MAX_SNS_MESSAGE_BYTES: usize = 256 * 1024;

/// Split the events into JSON arrays of at most `MAX_SNS_MESSAGE_BYTES` each.
fn chunk_messages(events: &[serde_json::Value]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut current: Vec<String> = Vec::new();
    // "[" + "]" + the commas between items.
    let mut size = 2;
    for event in events {
        let item = serde_json::to_string(event)?;
        if item.len() + 2 > MAX_SNS_MESSAGE_BYTES {
            anyhow::bail!(
                "one SNS event is {} bytes, over the 256 KiB message limit",
                item.len()
            );
        }
        let added = item.len() + usize::from(!current.is_empty());
        if size + added > MAX_SNS_MESSAGE_BYTES {
            out.push(format!("[{}]", current.join(",")));
            current.clear();
            size = 2;
        }
        size += item.len() + usize::from(!current.is_empty());
        current.push(item);
    }
    if !current.is_empty() {
        out.push(format!("[{}]", current.join(",")));
    }
    Ok(out)
}

fn parse_url(url: &str) -> Result<(String, String)> {
    // sns://us-east-1/arn:aws:sns:us-east-1:123:topic
    let rest = url.strip_prefix("sns://").context("Invalid SNS URI")?;
    let (region, arn) = rest
        .split_once('/')
        .context("SNS URI must be: sns://region/topic-arn")?;
    Ok((region.to_string(), arn.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_chunk_is_valid_json_under_the_limit_and_nothing_is_lost() {
        let events: Vec<_> = (0..5000)
            .map(|i| serde_json::json!({ "type": "metric", "metric_name": format!("m{i}"), "pad": "x".repeat(100) }))
            .collect();
        let chunks = chunk_messages(&events).unwrap();
        assert!(chunks.len() > 1);
        let mut total = 0;
        for c in &chunks {
            assert!(c.len() <= MAX_SNS_MESSAGE_BYTES, "{}", c.len());
            total += serde_json::from_str::<Vec<serde_json::Value>>(c).unwrap().len();
        }
        assert_eq!(total, 5000);
    }

    #[test]
    fn a_small_batch_is_one_message() {
        let events = vec![serde_json::json!({ "a": 1 }), serde_json::json!({ "b": 2 })];
        assert_eq!(chunk_messages(&events).unwrap(), vec![r#"[{"a":1},{"b":2}]"#.to_string()]);
    }
}
