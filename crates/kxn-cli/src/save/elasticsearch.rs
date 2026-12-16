use anyhow::{Context, Result};
use kxn_rules::SaveConfig;

use super::{LogRecord, MetricRecord, ScanRecord};

/// Save scan results + metrics to Elasticsearch or OpenSearch.
///
/// URL format: elasticsearch://host:9200/index or opensearch://host:9200/index
pub async fn save(
    config: &SaveConfig,
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<()> {
    let (base_url, index) = parse_es_url(&config.url)?;
    let client = crate::alerts::shared_client();

    // Bulk index scan records
    if !records.is_empty() {
        let mut body = String::new();
        for record in records {
            if config.only_errors && !record.error {
                continue;
            }
            let doc = serde_json::json!({
                "target": record.target,
                "provider": record.provider,
                "rule_name": record.rule_name,
                "rule_description": record.rule_description,
                "level": record.level,
                "level_label": record.level_label,
                "object_type": record.object_type,
                "object_content": record.object_content,
                "error": record.error,
                "messages": record.messages,
                "conditions": record.conditions,
                "compliance": record.compliance,
                "batch_id": record.batch_id,
                "origin": config.origin,
                "tags": record.tags,
                "@timestamp": record.timestamp.to_rfc3339(),
                "type": "scan",
            });
            body.push_str(&format!(
                "{{\"index\":{{\"_index\":\"{}\"}}}}\n{}\n",
                index,
                serde_json::to_string(&doc)?
            ));
        }

        if !body.is_empty() {
            ensure_index(client, &base_url, &index, IndexKind::Scans).await;
            bulk_index(client, &base_url, &body, config.compression.as_deref()).await?;
        }
    }

    // Bulk index metrics
    if !metrics.is_empty() {
        let mut body = String::new();
        for m in metrics {
            let doc = serde_json::json!({
                "target": m.target,
                "provider": m.provider,
                "resource_type": m.resource_type,
                "metric_name": m.metric_name,
                "object": m.object,
                "value_num": m.value_num,
                "value_str": m.value_str,
                "@timestamp": m.timestamp.to_rfc3339(),
                "type": "metric",
            });
            body.push_str(&format!(
                "{{\"index\":{{\"_index\":\"{}-metrics\"}}}}\n{}\n",
                index,
                serde_json::to_string(&doc)?
            ));
        }
        ensure_index(client, &base_url, &format!("{index}-metrics"), IndexKind::Metrics).await;
        bulk_index(client, &base_url, &body, config.compression.as_deref()).await?;
    }

    Ok(())
}

pub async fn save_logs(config: &SaveConfig, logs: &[LogRecord]) -> Result<()> {
    let (base_url, index) = parse_es_url(&config.url)?;
    let client = crate::alerts::shared_client();

    let mut body = String::new();
    for log in logs {
        let doc = serde_json::json!({
            "target": log.target,
            "source": log.source,
            "level": log.level,
            "message": log.message,
            "host": log.host,
            "unit": log.unit,
            "batch_id": log.batch_id,
            "tags": log.tags,
            "@timestamp": log.collected_at.to_rfc3339(),
            "type": "log",
        });
        body.push_str(&format!(
            "{{\"index\":{{\"_index\":\"{}-logs\"}}}}\n{}\n",
            index,
            serde_json::to_string(&doc)?
        ));
    }

    if !body.is_empty() {
        ensure_index(client, &base_url, &format!("{index}-logs"), IndexKind::Logs).await;
        bulk_index(client, &base_url, &body, config.compression.as_deref()).await?;
    }

    Ok(())
}

#[derive(Clone, Copy)]
enum IndexKind {
    Scans,
    Metrics,
    Logs,
}

/// The mapping kxn's documents need, sent when kxn creates the index.
///
/// Left to dynamic mapping, `conditions` and `object_content` broke the
/// index: their values change type from one rule to the next (`conditions.value`
/// is `true` for one rule and `0` for another), the first document fixed the
/// type, and every later document with another type was refused. They are
/// kept in `_source` but not indexed (`enabled: false`), which Elasticsearch
/// and OpenSearch both accept for any JSON value.
fn index_mapping(kind: IndexKind) -> serde_json::Value {
    let mut props = serde_json::json!({
        "@timestamp": { "type": "date" },
        "type": { "type": "keyword" },
        "target": { "type": "keyword" },
        "batch_id": { "type": "keyword" },
    });
    let extra = match kind {
        IndexKind::Scans => serde_json::json!({
            "provider": { "type": "keyword" },
            "rule_name": { "type": "keyword" },
            "level": { "type": "integer" },
            "level_label": { "type": "keyword" },
            "object_type": { "type": "keyword" },
            "origin": { "type": "keyword" },
            "error": { "type": "boolean" },
            "object_content": { "type": "object", "enabled": false },
            "conditions": { "type": "object", "enabled": false },
        }),
        IndexKind::Metrics => serde_json::json!({
            "provider": { "type": "keyword" },
            "resource_type": { "type": "keyword" },
            "metric_name": { "type": "keyword" },
            "object": { "type": "keyword" },
            "value_num": { "type": "double" },
            "value_str": { "type": "keyword", "ignore_above": 1024 },
        }),
        IndexKind::Logs => serde_json::json!({
            "source": { "type": "keyword" },
            "level": { "type": "keyword" },
            "host": { "type": "keyword" },
            "unit": { "type": "keyword" },
            "message": { "type": "text" },
        }),
    };
    if let (Some(p), Some(e)) = (props.as_object_mut(), extra.as_object()) {
        p.extend(e.clone());
    }
    serde_json::json!({ "mappings": { "properties": props } })
}

/// Create the index with kxn's mapping the first time this process writes to
/// it. An index that already exists is left as it is; a failure here is only
/// logged, since the bulk request that follows reports any real problem.
async fn ensure_index(client: &reqwest::Client, base_url: &str, index: &str, kind: IndexKind) {
    use std::collections::HashSet;
    use std::sync::{LazyLock, Mutex};
    static DONE: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);
    let key = format!("{base_url}/{index}");
    if DONE.lock().map(|d| d.contains(&key)).unwrap_or(false) {
        return;
    }
    let mut req = client.put(&key).json(&index_mapping(kind));
    if let (Ok(user), Ok(pass)) = (std::env::var("ES_USER"), std::env::var("ES_PASSWORD")) {
        req = req.basic_auth(user, Some(pass));
    }
    match req.send().await {
        Ok(resp) => {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if status.is_success() || text.contains("resource_already_exists_exception") {
                if let Ok(mut d) = DONE.lock() {
                    d.insert(key);
                }
            } else {
                tracing::warn!(index, %status, "could not create the index: {}", kxn_core::truncate(&text, 300));
            }
        }
        Err(e) => tracing::warn!(index, error = %e, "could not create the index"),
    }
}

fn parse_es_url(url: &str) -> Result<(String, String)> {
    // elasticsearch://host:9200/index → (http://host:9200, index)
    // opensearch://host:9200/index    → (http://host:9200, index)
    let url = url
        .replace("elasticsearch://", "http://")
        .replace("opensearch://", "http://");

    let parsed = url::Url::parse(&url).context("invalid Elasticsearch URL")?;
    let host = parsed.host_str().context("no host in ES URL")?;
    let port = parsed.port().unwrap_or(9200);
    let base_url = format!("http://{}:{}", host, port);

    let index = parsed
        .path()
        .trim_start_matches('/')
        .to_string();
    let index = if index.is_empty() {
        "kxn".to_string()
    } else {
        index
    };

    Ok((base_url, index))
}

async fn bulk_index(
    client: &reqwest::Client,
    base_url: &str,
    body: &str,
    compression: Option<&str>,
) -> Result<()> {
    let url = format!("{}/_bulk", base_url);

    let (payload, encoding) = super::compress_payload(body.to_string(), compression);
    let mut req = client
        .post(&url)
        .header("Content-Type", "application/x-ndjson");
    if let Some(enc) = encoding {
        req = req.header("Content-Encoding", enc);
    }
    req = req.body(payload);

    // Support basic auth via env vars
    if let (Ok(user), Ok(pass)) = (
        std::env::var("ES_USER"),
        std::env::var("ES_PASSWORD"),
    ) {
        req = req.basic_auth(user, Some(pass));
    }

    let resp = req.send().await.context("Elasticsearch bulk request failed")?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("Elasticsearch bulk failed ({}): {}", status, kxn_core::truncate(&text, 400));
    }
    check_bulk_items(&text)
}

/// `_bulk` answers 200 even when documents were refused: each item carries its
/// own status, and `errors` is true when any of them failed (a mapping
/// conflict, a read-only index, a full disk). Reading only the HTTP status
/// reported those documents as saved.
fn check_bulk_items(body: &str) -> Result<()> {
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        // Not JSON: nothing to check beyond the HTTP status.
        Err(_) => return Ok(()),
    };
    if parsed.get("errors").and_then(|e| e.as_bool()) != Some(true) {
        return Ok(());
    }
    let items = parsed.get("items").and_then(|i| i.as_array()).cloned().unwrap_or_default();
    let failed: Vec<&serde_json::Value> = items
        .iter()
        .filter_map(|item| item.as_object()?.values().next())
        .filter(|op| op.get("error").is_some())
        .collect();
    let first = failed
        .first()
        .and_then(|op| op.get("error"))
        .map(|e| {
            let kind = e.get("type").and_then(|t| t.as_str()).unwrap_or("error");
            let reason = e.get("reason").and_then(|r| r.as_str()).unwrap_or("");
            format!("{kind}: {reason}")
        })
        .unwrap_or_default();
    anyhow::bail!(
        "Elasticsearch refused {} of {} document(s); first: {}",
        failed.len(),
        items.len(),
        kxn_core::truncate(&first, 300)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_document_fails_the_save() {
        let body = r#"{"took":3,"errors":true,"items":[
            {"index":{"_index":"kxn","status":201}},
            {"index":{"_index":"kxn","status":400,"error":{"type":"document_parsing_exception","reason":"failed to parse field [object_content.x]"}}}
        ]}"#;
        let err = check_bulk_items(body).unwrap_err().to_string();
        assert!(err.contains("refused 1 of 2"), "{err}");
        assert!(err.contains("document_parsing_exception"), "{err}");
    }

    #[test]
    fn scan_mapping_keeps_free_form_fields_out_of_the_index() {
        let m = index_mapping(IndexKind::Scans);
        let props = &m["mappings"]["properties"];
        assert_eq!(props["conditions"]["enabled"], false);
        assert_eq!(props["object_content"]["enabled"], false);
        assert_eq!(props["@timestamp"]["type"], "date");
        assert_eq!(index_mapping(IndexKind::Metrics)["mappings"]["properties"]["value_num"]["type"], "double");
    }

    #[test]
    fn an_accepted_bulk_passes() {
        assert!(check_bulk_items(r#"{"took":1,"errors":false,"items":[{"index":{"status":201}}]}"#).is_ok());
    }

    /// Live check: `KXN_TEST_ES_URL=elasticsearch://host:9200/kxn-it` (a fresh
    /// index name; `ES_USER` / `ES_PASSWORD` when security is on). Two
    /// violations whose `conditions.value` differ in type used to leave one
    /// of them out of the index while the save reported success.
    #[tokio::test]
    #[ignore = "needs Elasticsearch or OpenSearch in KXN_TEST_ES_URL"]
    async fn live_documents_of_mixed_types_are_all_indexed() {
        let Ok(url) = std::env::var("KXN_TEST_ES_URL") else { return };
        let config = crate::save::parse_save_uri(&url).unwrap();
        let record = |value: serde_json::Value| crate::save::ScanRecord {
            target: "it".into(),
            provider: "test".into(),
            rule_name: "r".into(),
            rule_description: String::new(),
            level: 1,
            level_label: "warning".into(),
            object_type: "o".into(),
            object_content: serde_json::json!({ "v": value.clone() }),
            error: true,
            messages: vec![],
            conditions: serde_json::json!([{ "property": "v", "condition": "EQUAL", "value": value }]),
            compliance: vec![],
            batch_id: "it".into(),
            timestamp: chrono::Utc::now(),
            tags: Default::default(),
        };
        save(&config, &[record(serde_json::json!(true)), record(serde_json::json!(0))], &[])
            .await
            .unwrap();
        let (base, index) = parse_es_url(&config.url).unwrap();
        let client = crate::alerts::shared_client();
        let auth = |req: reqwest::RequestBuilder| match (std::env::var("ES_USER"), std::env::var("ES_PASSWORD")) {
            (Ok(u), Ok(p)) => req.basic_auth(u, Some(p)),
            _ => req,
        };
        auth(client.post(format!("{base}/{index}/_refresh"))).send().await.unwrap();
        let count: serde_json::Value = auth(client.get(format!("{base}/{index}/_count?q=batch_id:it")))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(count["count"].as_u64().unwrap() >= 2, "{count}");
    }
}
