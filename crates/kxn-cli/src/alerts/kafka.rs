use anyhow::{Context, Result};

use crate::commands::watch::Violation;

/// Parse Kafka URI: `kafka://rest-proxy:8082/topic`
fn parse_config(url: &str) -> Result<(String, String)> {
    let rest = url
        .strip_prefix("kafka://")
        .context("Invalid Kafka URI")?;

    let (brokers, topic) = rest
        .rsplit_once('/')
        .context("Kafka URI must be: kafka://rest-proxy:8082/topic")?;

    if brokers.is_empty() || topic.is_empty() {
        anyhow::bail!("Kafka URI must include broker(s) and topic");
    }

    Ok((brokers.to_string(), topic.to_string()))
}

/// Build Kafka event payload.
fn build_event(violations: &[Violation], target: &str) -> serde_json::Value {
    let items: Vec<serde_json::Value> = violations
        .iter()
        .map(|v| {
            serde_json::json!({
                "rule": v.rule,
                "level": v.level,
                "level_label": v.level_label,
                "description": v.description,
                "messages": v.messages,
                "object_type": v.object_type,
                "provider": v.provider,
                "compliance": v.compliance,
            })
        })
        .collect();

    serde_json::json!({
        "source": "kxn",
        "target": target,
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "violation_count": violations.len(),
        "violations": items,
    })
}

/// Send violations as a Kafka event via the REST Proxy (Confluent-compatible).
///
/// Uses Kafka REST Proxy: POST /topics/{topic}
/// URI: kafka://rest-proxy-host:8082/topic-name
///
/// There is no direct Kafka-protocol mode: the host must be a REST Proxy.
pub async fn send(
    client: &reqwest::Client,
    url: &str,
    violations: &[Violation],
    target: &str,
) -> Result<()> {
    let (brokers, topic) = parse_config(url)?;
    let event = build_event(violations, target);

    let payload = serde_json::json!({
        "records": [{
            "value": event,
        }]
    });

    let api_url = format!("http://{}/topics/{}", brokers, topic);

    let resp = client
        .post(&api_url)
        .header("Content-Type", "application/vnd.kafka.json.v2+json")
        .json(&payload)
        .send()
        .await?;
    crate::save::check_http_response(resp, "Kafka REST Proxy").await
}
