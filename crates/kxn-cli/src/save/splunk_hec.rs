use anyhow::{Context, Result};
use kxn_rules::SaveConfig;

use super::{LogRecord, MetricRecord, ScanRecord};

/// Save scan results to Splunk via HTTP Event Collector (HEC).
///
/// URL format: splunkhec://host:8088/index (see `parse_url` for the options)
/// Auth: SPLUNK_HEC_TOKEN env var
pub async fn save(
    config: &SaveConfig,
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<()> {
    let target = parse_url(&config.url)?;
    let index = target.index.clone();
    let token = std::env::var("SPLUNK_HEC_TOKEN")
        .context("SPLUNK_HEC_TOKEN env var required for Splunk HEC")?;

    let mut body = String::new();

    for r in records {
        if config.only_errors && !r.error {
            continue;
        }
        let event = serde_json::json!({
            "event": {
                "type": "scan",
                "target": r.target,
                "provider": r.provider,
                "rule_name": r.rule_name,
                "rule_description": r.rule_description,
                "level": r.level,
                "level_label": r.level_label,
                "error": r.error,
                "messages": r.messages,
                "compliance": r.compliance,
                "batch_id": r.batch_id,
            },
            "sourcetype": "kxn:scan",
            "source": "kxn",
            "index": index,
            "time": epoch_seconds(r.timestamp),
        });
        body.push_str(&serde_json::to_string(&event)?);
        body.push('\n');
    }

    for m in metrics {
        let event = serde_json::json!({
            "event": {
                "type": "metric",
                "target": m.target,
                "provider": m.provider,
                "resource_type": m.resource_type,
                "metric_name": m.metric_name,
                "object": m.object,
                "value_num": m.value_num,
                "value_str": m.value_str,
            },
            "sourcetype": "kxn:metric",
            "source": "kxn",
            "index": index,
            "time": epoch_seconds(m.timestamp),
        });
        body.push_str(&serde_json::to_string(&event)?);
        body.push('\n');
    }

    if body.is_empty() {
        return Ok(());
    }

    send(&target, &token, body, config.compression.as_deref()).await
}

pub async fn save_logs(config: &SaveConfig, logs: &[LogRecord]) -> Result<()> {
    let target = parse_url(&config.url)?;
    let index = target.index.clone();
    let token = std::env::var("SPLUNK_HEC_TOKEN")
        .context("SPLUNK_HEC_TOKEN env var required for Splunk HEC")?;

    let mut body = String::new();
    for log in logs {
        let event = serde_json::json!({
            "event": {
                "type": "log",
                "target": log.target,
                "source": log.source,
                "level": log.level,
                "message": log.message,
                "host": log.host,
                "unit": log.unit,
                "batch_id": log.batch_id,
            },
            "sourcetype": "kxn:log",
            "source": "kxn",
            "index": index,
            "time": epoch_seconds(log.collected_at),
        });
        body.push_str(&serde_json::to_string(&event)?);
        body.push('\n');
    }

    if body.is_empty() {
        return Ok(());
    }

    send(&target, &token, body, config.compression.as_deref()).await
}

/// Where the events go, from the save URI.
#[derive(Debug, PartialEq)]
struct HecTarget {
    base_url: String,
    index: String,
    /// Accept a certificate that does not verify (Splunk's default
    /// self-signed one): `?insecure=true`.
    insecure: bool,
}

/// `splunkhec://host:8088/index` (HTTPS), `splunkhec+http://host:8088/index`
/// (plain HTTP, for a HEC with SSL turned off). `?insecure=true` accepts a
/// certificate that does not verify, such as the self-signed one Splunk
/// Enterprise ships with.
fn parse_url(url: &str) -> Result<HecTarget> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("splunkhec+http://") {
        ("http", r)
    } else if let Some(r) = url
        .strip_prefix("splunkhec://")
        .or_else(|| url.strip_prefix("splunk-hec://"))
    {
        ("https", r)
    } else {
        anyhow::bail!("Invalid Splunk HEC URI");
    };

    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let insecure = query.split('&').any(|kv| {
        matches!(kv.split_once('='), Some(("insecure", v)) if v == "true" || v == "1")
            || kv == "insecure"
    });
    let (host_port, index) = rest.split_once('/').unwrap_or((rest, "kxn"));
    let index = index.trim_end_matches('/');
    let index = if index.is_empty() { "kxn" } else { index };

    Ok(HecTarget {
        base_url: format!("{scheme}://{host_port}"),
        index: index.to_string(),
        insecure,
    })
}

fn client_for(target: &HecTarget) -> &'static reqwest::Client {
    use std::sync::LazyLock;
    static INSECURE: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .danger_accept_invalid_certs(true)
            .build()
            .expect("HTTP client for Splunk HEC")
    });
    if target.insecure {
        &INSECURE
    } else {
        crate::alerts::shared_client()
    }
}

/// HEC answers 200 with `{"text":"Success","code":0}`; anything else names
/// the reason (bad token, unknown index, disabled HEC).
async fn send(target: &HecTarget, token: &str, body: String, compression: Option<&str>) -> Result<()> {
    let url = format!("{}/services/collector/event", target.base_url);
    let (payload, encoding) = super::compress_payload(body, compression);
    let mut req = client_for(target)
        .post(&url)
        .header("Authorization", format!("Splunk {}", token))
        .header("Content-Type", "application/json");
    if let Some(enc) = encoding {
        req = req.header("Content-Encoding", enc);
    }
    let resp = req.body(payload).send().await.context("Splunk HEC request failed")?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!("Splunk HEC error ({}): {}", status, kxn_core::truncate(&text, 300));
    }
    Ok(())
}

/// HEC `time`: epoch seconds with milliseconds, so events of one second keep
/// their order (whole seconds collapsed them).
fn epoch_seconds(t: chrono::DateTime<chrono::Utc>) -> f64 {
    t.timestamp_millis() as f64 / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_by_default_with_index() {
        assert_eq!(
            parse_url("splunkhec://splunk:8088/main").unwrap(),
            HecTarget { base_url: "https://splunk:8088".into(), index: "main".into(), insecure: false }
        );
    }

    #[test]
    fn plain_http_and_insecure_options() {
        let t = parse_url("splunkhec+http://splunk:8088").unwrap();
        assert_eq!((t.base_url.as_str(), t.index.as_str(), t.insecure), ("http://splunk:8088", "kxn", false));
        let t = parse_url("splunk-hec://splunk:8088/sec?insecure=true").unwrap();
        assert_eq!((t.base_url.as_str(), t.index.as_str(), t.insecure), ("https://splunk:8088", "sec", true));
    }
}
