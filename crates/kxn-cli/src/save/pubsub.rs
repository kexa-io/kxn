use anyhow::{Context, Result};
use kxn_rules::SaveConfig;

use super::{MetricRecord, ScanRecord};

/// Save scan results to Google Cloud Pub/Sub.
///
/// URL format: pubsub://project-id/topic-name
/// Auth: GOOGLE_APPLICATION_CREDENTIALS or gcloud default credentials
pub async fn save(
    config: &SaveConfig,
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<()> {
    let (project, topic) = parse_url(&config.url)?;
    let client = crate::alerts::shared_client();

    let mut messages = Vec::new();

    for r in records {
        if config.only_errors && !r.error {
            continue;
        }
        let data = serde_json::json!({
            "type": "scan",
            "target": r.target,
            "provider": r.provider,
            "rule_name": r.rule_name,
            "level": r.level,
            "level_label": r.level_label,
            "error": r.error,
            "messages": r.messages,
            "compliance": r.compliance,
            "batch_id": r.batch_id,
            "timestamp": r.timestamp.to_rfc3339(),
        });
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_string(&data)?,
        );
        messages.push(serde_json::json!({
            "data": encoded,
            "attributes": {
                "source": "kxn",
                "type": "scan",
                "provider": r.provider,
            }
        }));
    }

    for m in metrics {
        let data = serde_json::json!({
            "type": "metric",
            "target": m.target,
            "provider": m.provider,
            "resource_type": m.resource_type,
            "metric_name": m.metric_name,
            "object": m.object,
            "value_num": m.value_num,
            "value_str": m.value_str,
            "timestamp": m.timestamp.to_rfc3339(),
        });
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_string(&data)?,
        );
        messages.push(serde_json::json!({
            "data": encoded,
            "attributes": {
                "source": "kxn",
                "type": "metric",
            }
        }));
    }

    if messages.is_empty() {
        return Ok(());
    }

    // `PUBSUB_EMULATOR_HOST` (read by Google's own client libraries) sends
    // the messages to the Pub/Sub emulator, without credentials.
    let emulator = std::env::var("PUBSUB_EMULATOR_HOST").ok().filter(|h| !h.is_empty());
    let base = match &emulator {
        Some(host) if host.contains("://") => host.trim_end_matches('/').to_string(),
        Some(host) => format!("http://{}", host.trim_end_matches('/')),
        None => "https://pubsub.googleapis.com".to_string(),
    };
    let token = match emulator {
        Some(_) => None,
        None => Some(get_access_token().await?),
    };
    let url = format!("{}/v1/projects/{}/topics/{}:publish", base, project, topic);

    // A publish request holds at most 1000 messages and 10 MB.
    for batch in publish_batches(messages) {
        let mut req = client
            .post(&url)
            .json(&serde_json::json!({ "messages": batch }));
        if let Some(token) = &token {
            req = req.bearer_auth(token);
        }
        let resp = req.send().await.context("Google Pub/Sub request failed")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            anyhow::bail!("Google Pub/Sub error ({}): {}", status, kxn_core::truncate(&text, 400));
        }
    }

    Ok(())
}

const MAX_MESSAGES_PER_PUBLISH: usize = 1000;
/// Below the 10 MB request limit, leaving room for the JSON envelope.
const MAX_BYTES_PER_PUBLISH: usize = 9 * 1024 * 1024;

fn publish_batches(messages: Vec<serde_json::Value>) -> Vec<Vec<serde_json::Value>> {
    let mut batches = Vec::new();
    let mut current = Vec::new();
    let mut size = 0;
    for m in messages {
        let len = m.to_string().len();
        if !current.is_empty()
            && (current.len() >= MAX_MESSAGES_PER_PUBLISH || size + len > MAX_BYTES_PER_PUBLISH)
        {
            batches.push(std::mem::take(&mut current));
            size = 0;
        }
        size += len;
        current.push(m);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

fn parse_url(url: &str) -> Result<(String, String)> {
    let rest = url
        .strip_prefix("pubsub://")
        .context("Invalid Pub/Sub URI")?;
    let (project, topic) = rest
        .split_once('/')
        .context("Pub/Sub URI must be: pubsub://project-id/topic")?;
    if project.is_empty() || topic.is_empty() {
        anyhow::bail!("Pub/Sub URI must include project and topic");
    }
    Ok((project.to_string(), topic.to_string()))
}

async fn get_access_token() -> Result<String> {
    let provider = gcp_auth::provider()
        .await
        .context("GCP auth failed — set GOOGLE_APPLICATION_CREDENTIALS")?;
    let token = provider
        .token(&["https://www.googleapis.com/auth/pubsub"])
        .await
        .context("Failed to get GCP token")?;
    Ok(token.as_str().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_hold_at_most_1000_messages() {
        let msgs: Vec<_> = (0..2500).map(|i| serde_json::json!({ "data": i.to_string() })).collect();
        let sizes: Vec<usize> = publish_batches(msgs).iter().map(Vec::len).collect();
        assert_eq!(sizes, vec![1000, 1000, 500]);
    }

    #[test]
    fn batches_stay_under_the_request_size_limit() {
        let big = "x".repeat(4 * 1024 * 1024);
        let msgs: Vec<_> = (0..3).map(|_| serde_json::json!({ "data": big })).collect();
        let sizes: Vec<usize> = publish_batches(msgs).iter().map(Vec::len).collect();
        assert_eq!(sizes, vec![2, 1]);
    }
}
