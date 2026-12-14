pub mod usage;
mod postgres;
mod mysql;

/// Resolve a save URL: if it doesn't contain "://", treat it as an env var name.
pub(crate) fn resolve_url(url: &str) -> String {
    if !url.contains("://") {
        std::env::var(url).unwrap_or_else(|_| url.to_string())
    } else {
        url.to_string()
    }
}

/// Fail with the server's own words when an HTTP save backend refuses a
/// write. `error_for_status()` alone kept only the status ("InfluxDB write
/// error"), dropping the body that names the cause (unknown bucket, bad
/// token, unknown topic).
pub(crate) async fn check_http_response(resp: reqwest::Response, what: &str) -> Result<()> {
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let body = resp.text().await.unwrap_or_default();
    anyhow::bail!("{what} failed ({status}): {}", kxn_core::truncate(body.trim(), 300))
}

/// Apply payload compression to an HTTP save-backend body.
///
/// Returns `(compressed_bytes, content_encoding_header_value)` when a
/// supported algorithm is configured, or `(original_bytes, None)` when
/// `compression` is `None` / unsupported.
///
/// Supported algorithms: `"gzip"` (RFC 1952, via flate2).
/// Unsupported values log a warning and fall through uncompressed so a typo
/// never breaks a scan pipeline silently.
pub(crate) fn compress_payload(
    body: impl Into<Vec<u8>>,
    compression: Option<&str>,
) -> (Vec<u8>, Option<&'static str>) {
    let body = body.into();
    match compression.map(str::to_ascii_lowercase).as_deref() {
        None | Some("") | Some("none") | Some("off") | Some("false") => (body, None),
        Some("gzip") | Some("gz") => {
            use std::io::Write;
            let mut enc =
                flate2::write::GzEncoder::new(Vec::with_capacity(body.len() / 2), flate2::Compression::default());
            if let Err(e) = enc.write_all(&body) {
                tracing::warn!("gzip compress_payload write_all failed, sending uncompressed: {}", e);
                return (body, None);
            }
            match enc.finish() {
                Ok(compressed) => (compressed, Some("gzip")),
                Err(e) => {
                    tracing::warn!("gzip compress_payload finish failed, sending uncompressed: {}", e);
                    (body, None)
                }
            }
        }
        Some(other) => {
            tracing::warn!(
                "unknown save compression '{}' — sending uncompressed payload",
                other
            );
            (body, None)
        }
    }
}
mod mongo;
mod cassandra;
mod mssql;
mod cloud_storage;
mod elasticsearch;
mod eventhubs;
mod file;
mod influxdb;
mod kafka;
mod pubsub;
mod redis;
mod loki;
mod sns;
mod splunk_hec;

use anyhow::Result;
use kxn_rules::SaveConfig;
use serde::Serialize;
use serde_json::Value;

/// A scan result row to persist
#[derive(Debug, Clone, Serialize)]
pub struct ScanRecord {
    pub target: String,
    pub provider: String,
    pub rule_name: String,
    pub rule_description: String,
    pub level: u8,
    pub level_label: String,
    pub object_type: String,
    pub object_content: Value,
    pub error: bool,
    pub messages: Vec<String>,
    pub conditions: Value,
    pub compliance: Vec<kxn_core::ComplianceRef>,
    pub batch_id: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub tags: std::collections::HashMap<String, String>,
}

/// A log entry collected from a remote target
#[derive(Debug, Clone, Serialize)]
pub struct LogRecord {
    pub target: String,
    pub source: String,
    pub level: String,
    pub message: String,
    pub host: Option<String>,
    pub unit: Option<String>,
    pub collected_at: chrono::DateTime<chrono::Utc>,
    pub batch_id: String,
    pub tags: std::collections::HashMap<String, String>,
}

/// A flat metric data point for time-series (Grafana)
#[derive(Debug, Clone, Serialize)]
pub struct MetricRecord {
    pub target: String,
    pub provider: String,
    pub resource_type: String,
    pub metric_name: String,
    pub value_num: Option<f64>,
    pub value_str: Option<String>,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// The gathered item the value was read from (`namespace/name`, `name`,
    /// `id`, ...) when it has one. Several items of one resource type carry
    /// the same metric names; a time-series store needs this to keep them
    /// apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
}

/// A short identity for a gathered item or a violation's object, from the
/// fields providers use to name things: `namespace/name[/container]`, where
/// the name is the first of `name`, `id`, `url`, `host`, `cve_id`, `pod`,
/// `metadata.name`, else `phase` (rows counted per namespace and phase).
pub(crate) fn object_name(item: &Value) -> Option<String> {
    fn text(v: Option<&Value>) -> Option<&str> {
        v.and_then(|v| v.as_str()).filter(|s| !s.is_empty())
    }
    let name = ["name", "id", "url", "host", "cve_id", "pod"]
        .iter()
        .find_map(|k| text(item.get(*k)))
        .or_else(|| text(item.pointer("/metadata/name")))
        .or_else(|| text(item.get("phase")))?;
    let mut parts = Vec::new();
    if let Some(ns) = text(item.get("namespace")).or_else(|| text(item.pointer("/metadata/namespace"))) {
        parts.push(ns);
    }
    parts.push(name);
    if let Some(container) = text(item.get("container")) {
        parts.push(container);
    }
    Some(parts.join("/"))
}

/// A raw object scraped from a provider's `gather()` output, persisted on
/// every cycle independently of rule outcomes. Lets dashboards count
/// objects-by-kind even when no compliance rule fires.
#[derive(Debug, Clone, Serialize)]
pub struct RawResourceRecord {
    pub target: String,
    pub provider: String,
    pub resource_type: String,
    pub content: Value,
    pub batch_id: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Resource types whose payload is a flat metric bag with hundreds of
/// `name → value` entries (e.g. a Prometheus `/metrics` scrape). The
/// metrics flattener already explodes them into the `metrics` table on
/// every cycle, so persisting the same bag as a 300+ KB row in the
/// `resources` table is pure duplication and balloons the database with
/// no operator value.
///
/// On prd-rtk-cld-01 a single Traefik scraper at 30 s interval generated
/// 65 M rows / 31 GB in the `resources` table over a few months before
/// this skip-list landed.
const PURE_METRIC_RAW_SKIP: &[&str] = &["prometheus_metrics"];

/// Build one `RawResourceRecord` per gathered item across all resource
/// types, ready to feed into `save_raw_resources`. Pure-metric types
/// listed in `PURE_METRIC_RAW_SKIP` are skipped — the metrics pipeline
/// in `flatten_gathered` covers them and the raw payload would just
/// bloat the `resources` table.
pub fn flatten_gathered_resources(
    gathered: &Value,
    target: &str,
    provider: &str,
    batch_id: &str,
    timestamp: chrono::DateTime<chrono::Utc>,
) -> Vec<RawResourceRecord> {
    let mut out = Vec::new();
    let obj = match gathered.as_object() {
        Some(o) => o,
        None => return out,
    };
    for (resource_type, resources) in obj {
        if PURE_METRIC_RAW_SKIP.contains(&resource_type.as_str()) {
            continue;
        }
        let items = match resources.as_array() {
            Some(arr) => arr,
            None => continue,
        };
        for item in items {
            if item.get("error").is_some() {
                continue;
            }
            out.push(RawResourceRecord {
                target: target.to_string(),
                provider: provider.to_string(),
                resource_type: resource_type.clone(),
                content: item.clone(),
                batch_id: batch_id.to_string(),
                timestamp,
            });
        }
    }
    out
}

/// What `save_all` actually managed to do.
///
/// A backend failure must not stop the others, so they are collected rather
/// than returned as an error — but they must not be swallowed either. The
/// caller used to be handed `Ok(())` whatever happened and printed "results
/// saved to N backend(s)" while a WARN nobody sees said the write had failed.
#[derive(Debug, Default)]
pub struct SaveOutcome {
    pub ok: usize,
    /// `(backend, error)` for each backend that did not accept the write.
    pub failures: Vec<(String, String)>,
}

impl SaveOutcome {
    /// Collapse into a plain result: a backend that refused the write is a
    /// failure of the save, even when the others accepted it. Callers that only
    /// need "did it work" use this; callers that report partial success read
    /// the fields.
    pub fn into_result(self) -> Result<usize> {
        if self.failures.is_empty() {
            Ok(self.ok)
        } else {
            Err(anyhow::anyhow!(self.failure_summary()))
        }
    }

    /// One line naming every backend that failed, for the operator.
    pub fn failure_summary(&self) -> String {
        self.failures
            .iter()
            .map(|(backend, err)| format!("{backend}: {err}"))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

/// Save scan records + raw metrics to all configured backends
/// Copy the records with one [[save]] block's tags added.
fn with_block_tags(records: &[ScanRecord], tags: &toml::Table) -> Vec<ScanRecord> {
    records
        .iter()
        .map(|r| {
            let mut r = r.clone();
            for (k, v) in tags {
                let value = match v {
                    toml::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                r.tags.insert(k.clone(), value);
            }
            r
        })
        .collect()
}

/// Mask the credentials of every URI a record carries before it leaves the
/// process. The target name was already redacted, but the gathered object was
/// stored as collected: scanning `http://user:pw@host` wrote the password in
/// `object_content.url` of every violation, on every backend.
///
/// Only strings that are a single token holding `://` are rewritten, so free
/// text (a config file, a log line) is not mangled by the URI pattern.
fn redact_record(r: &mut ScanRecord) {
    fn walk(v: &mut Value) {
        match v {
            Value::String(s) if s.contains("://") && !s.chars().any(char::is_whitespace) => {
                let red = kxn_rules::secrets::redact(s);
                if red != *s {
                    *s = red;
                }
            }
            Value::Array(items) => items.iter_mut().for_each(walk),
            Value::Object(map) => map.values_mut().for_each(walk),
            _ => {}
        }
    }
    r.target = kxn_rules::secrets::redact(&r.target);
    walk(&mut r.object_content);
    walk(&mut r.conditions);
}

pub async fn save_all(
    configs: &[SaveConfig],
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<SaveOutcome> {
    let mut outcome = SaveOutcome::default();
    let redacted: Vec<ScanRecord> = records
        .iter()
        .cloned()
        .map(|mut r| {
            redact_record(&mut r);
            r
        })
        .collect();
    let records = redacted.as_slice();
    for config in configs {
        // This block's [save.tags], on top of whatever the record carries.
        let tagged;
        let recs: &[ScanRecord] = if config.tags.is_empty() {
            records
        } else {
            tagged = with_block_tags(records, &config.tags);
            &tagged
        };
        let result = match config.backend.as_str() {
            "postgres" | "postgresql" => postgres::save(config, recs, metrics).await,
            "mysql" | "mariadb" => mysql::save(config, recs, metrics).await,
            "mongodb" | "mongo" => mongo::save(config, recs, metrics).await,
            "cassandra" | "scylla" => cassandra::save(config, recs, metrics).await,
            "mssql" | "sqlserver" => mssql::save(config, recs, metrics).await,
            "s3" | "gcs" | "azure" | "cloud" => cloud_storage::save(config, recs, metrics).await,
            "elasticsearch" | "opensearch" | "elastic" => elasticsearch::save(config, recs, metrics).await,
            "file" | "jsonl" => file::save(config, recs, metrics).await,
            "kafka" => kafka::save(config, recs, metrics).await,
            "eventhubs" | "eventhub" => eventhubs::save(config, recs, metrics).await,
            "sns" => sns::save(config, recs, metrics).await,
            "pubsub" => pubsub::save(config, recs, metrics).await,
            "redis" => redis::save(config, recs, metrics).await,
            "splunkhec" | "splunk-hec" => splunk_hec::save(config, recs, metrics).await,
            "loki" | "grafana-loki" => loki::save(config, recs, metrics).await,
            "influxdb" | "influx" => influxdb::save(config, recs, metrics).await,
            other => {
                tracing::warn!(backend = %other, "unknown save backend, skipping");
                continue;
            }
        };
        match result {
            Ok(()) => outcome.ok += 1,
            Err(e) => {
                tracing::warn!(backend = %config.backend, error = %e, "save backend error");
                outcome
                    .failures
                    .push((config.backend.clone(), kxn_core::truncate(&e.to_string(), 300).to_string()));
            }
        }
    }
    Ok(outcome)
}

/// Persist raw gathered resources on every cycle, regardless of whether any
/// rule fires. Today this only writes to the postgres backend's `resources`
/// table — other save backends keep the rule-driven behaviour. Adding
/// support to elasticsearch / loki / mongo is a separate iteration.
pub async fn save_raw_resources(
    configs: &[SaveConfig],
    records: &[RawResourceRecord],
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    for config in configs {
        let result = match config.backend.as_str() {
            "postgres" | "postgresql" => postgres::save_raw_resources(config, records).await,
            // Other backends are no-ops for raw resources for now; the
            // metrics/scans pipelines still run as before.
            _ => Ok(()),
        };
        if let Err(e) = result {
            tracing::warn!(
                backend = %config.backend,
                error = %e,
                "save_raw_resources backend error"
            );
        }
    }
    Ok(())
}

/// Save log records to all configured backends
pub async fn save_logs(
    configs: &[SaveConfig],
    logs: &[LogRecord],
) -> Result<()> {
    if logs.is_empty() {
        return Ok(());
    }
    for config in configs {
        let result = match config.backend.as_str() {
            "postgres" | "postgresql" => postgres::save_logs(config, logs).await,
            "mysql" | "mariadb" => mysql::save_logs(config, logs).await,
            "mongodb" | "mongo" => mongo::save_logs(config, logs).await,
            "cassandra" | "scylla" => cassandra::save_logs(config, logs).await,
            "mssql" | "sqlserver" => mssql::save_logs(config, logs).await,
            "elasticsearch" | "opensearch" | "elastic" => elasticsearch::save_logs(config, logs).await,
            "file" | "jsonl" => file::save_logs(config, logs).await,
            "kafka" => kafka::save_logs(config, logs).await,
            "splunkhec" | "splunk-hec" => splunk_hec::save_logs(config, logs).await,
            "loki" | "grafana-loki" => loki::save_logs(config, logs).await,
            _ => {
                tracing::debug!("Backend '{}' has no native log support, skipping", config.backend);
                continue;
            }
        };
        if let Err(e) = result {
            tracing::warn!(backend = %config.backend, error = %e, "save logs backend error");
        }
    }
    Ok(())
}

/// Parse a save URI into a SaveConfig.
///
/// Supported schemes:
///   postgresql://user:pass@host:5432/db
///   mongodb://user:pass@host:27017/db
///   mysql://user:pass@host:3306/db
///   elasticsearch://host:9200/index
///   opensearch://host:9200/index
///   s3://bucket/prefix
///   gs://bucket/prefix
///   az://container/prefix
///   file://./results.jsonl
///   loki://host:3100, loki+https://host
pub fn parse_save_uri(uri: &str) -> Result<SaveConfig> {
    let (backend, url) = if uri.starts_with("postgresql://") || uri.starts_with("postgres://") {
        ("postgres".to_string(), uri.to_string())
    } else if uri.starts_with("mysql://") {
        ("mysql".to_string(), uri.to_string())
    } else if uri.starts_with("mongodb://") || uri.starts_with("mongodb+srv://") {
        ("mongodb".to_string(), uri.to_string())
    } else if uri.starts_with("cassandra://") || uri.starts_with("scylla://") {
        ("cassandra".to_string(), uri.to_string())
    } else if uri.starts_with("mssql://") || uri.starts_with("sqlserver://") {
        ("mssql".to_string(), uri.to_string())
    } else if uri.starts_with("elasticsearch://") {
        ("elasticsearch".to_string(), uri.to_string())
    } else if uri.starts_with("opensearch://") {
        ("opensearch".to_string(), uri.to_string())
    } else if uri.starts_with("s3://") {
        ("s3".to_string(), uri.to_string())
    } else if uri.starts_with("gs://") {
        ("gcs".to_string(), uri.to_string())
    } else if uri.starts_with("az://") {
        ("azure".to_string(), uri.to_string())
    } else if uri.starts_with("file://") {
        ("file".to_string(), uri.to_string())
    } else if uri.starts_with("kafka://") {
        ("kafka".to_string(), uri.to_string())
    } else if uri.starts_with("eventhubs://") || uri.starts_with("eventhub://") {
        ("eventhubs".to_string(), uri.to_string())
    } else if uri.starts_with("sns://") {
        ("sns".to_string(), uri.to_string())
    } else if uri.starts_with("pubsub://") {
        ("pubsub".to_string(), uri.to_string())
    } else if uri.starts_with("redis://") || uri.starts_with("redis+webdis://") {
        ("redis".to_string(), uri.to_string())
    } else if uri.starts_with("splunkhec://")
        || uri.starts_with("splunkhec+http://")
        || uri.starts_with("splunk-hec://") {
        ("splunkhec".to_string(), uri.to_string())
    } else if uri.starts_with("influxdb://") {
        ("influxdb".to_string(), uri.to_string())
    } else if uri.starts_with("loki://") || uri.starts_with("loki+https://") {
        ("loki".to_string(), uri.to_string())
    } else {
        anyhow::bail!(
            "Unsupported save URI '{}'. Supported: postgresql://, mongodb://, mysql://, \
             cassandra://, mssql://, elasticsearch://, opensearch://, s3://, gs://, az://, file://, kafka://, \
             eventhubs://, sns://, pubsub://, redis://, splunkhec://, influxdb://, \
             loki://, loki+https://",
            kxn_rules::secrets::redact(uri)
        );
    };

    Ok(SaveConfig {
        backend,
        url,
        origin: "kxn".to_string(),
        only_errors: false,
        tags: toml::Table::new(),
        compression: None,
        retention: Default::default(),
    })
}

/// Resource types that produce useful numeric time-series metrics.
/// Config-style types (sysctl, sshd_config, users, services, file_permissions)
/// are saved as scan results (JSONB) but not as flat metrics.
const METRIC_RESOURCE_TYPES: &[&str] = &[
    "system_stats",
    "os_info",
    "pg_settings",
    "mysql_variables",
    "http_response",
    "db_stats",
    // Kubernetes provider time-series
    "cluster_stats",
    "node_metrics",
    "pod_metrics",
    // Kubernetes provider monitoring probes (write rows on every cycle so
    // dashboards have continuous data even when no rule fails).
    "tls_certs",
    "pod_resource",
    "pod_efficiency",
    "k8s_jobs",
    "netpol_coverage",
    "disk_usage",
    "endpoints",
    "endpoint_slices",
    "replicasets",
    "leases",
    "csi_drivers",
    "csi_nodes",
    "volume_attachments",
    "certificate_signing_requests",
    "runtime_classes",
    "pod_restarts",
    "pod_status_phase",
    "container_oom_kills",
    "flow_schemas",
    "priority_level_configurations",
    "validating_admission_policies",
    "validating_admission_policy_bindings",
    "server_version",
    "api_resources_summary",
    "container_network",
    "node_runtime",
    "istio_virtual_services",
    "istio_gateways",
    "argo_applications",
    "argo_workflows",
    "cert_manager_certificates",
    "prometheus_rules",
    "service_monitors",
    "flux_kustomizations",
    "dns_health",
    // Prometheus exposition scrape (any /metrics endpoint: Traefik,
    // node-exporter, blackbox-exporter, custom apps, etc.)
    "prometheus_metrics",
];

/// The outcome counts of one scan cycle, as metrics. Only violations are
/// stored in `scans`, so without these a dashboard cannot tell how many checks
/// passed: a pass rate computed from `scans` was always 0 %. The names match
/// the Prometheus gauges of `kxn watch --metrics-port`.
pub fn scan_count_metrics(
    target: &str,
    provider: &str,
    total: usize,
    passed: usize,
    failed: usize,
    not_evaluated: usize,
    timestamp: chrono::DateTime<chrono::Utc>,
) -> Vec<MetricRecord> {
    [
        ("rules_total", total),
        ("rules_passed", passed),
        ("rules_failed", failed),
        ("rules_not_evaluated", not_evaluated),
    ]
    .into_iter()
    .map(|(name, value)| MetricRecord {
        target: target.to_string(),
        provider: provider.to_string(),
        resource_type: "kxn_scan".to_string(),
        metric_name: name.to_string(),
        value_num: Some(value as f64),
        value_str: None,
        timestamp,
        object: None,
    })
    .collect()
}

/// Flatten gathered JSON into individual metric records for time-series
pub fn flatten_gathered(
    gathered: &Value,
    target: &str,
    provider: &str,
    timestamp: chrono::DateTime<chrono::Utc>,
) -> Vec<MetricRecord> {
    let mut metrics = Vec::new();

    let obj = match gathered.as_object() {
        Some(o) => o,
        None => return metrics,
    };

    for (resource_type, resources) in obj {
        // Only flatten resource types that produce useful time-series
        if !METRIC_RESOURCE_TYPES.contains(&resource_type.as_str()) {
            continue;
        }

        let items = match resources.as_array() {
            Some(arr) => arr.clone(),
            None => continue,
        };

        for item in &items {
            if item.get("error").is_some() {
                continue;
            }

            let item_obj = match item.as_object() {
                Some(o) => o,
                None => continue,
            };
            let object = object_name(item);

            for (key, value) in item_obj {
                let (value_num, value_str) = extract_metric_value(value);
                metrics.push(MetricRecord {
                    target: target.to_string(),
                    provider: provider.to_string(),
                    resource_type: resource_type.clone(),
                    metric_name: key.clone(),
                    value_num,
                    value_str,
                    timestamp,
                    object: object.clone(),
                });
            }
        }
    }

    metrics
}

fn extract_metric_value(value: &Value) -> (Option<f64>, Option<String>) {
    match value {
        Value::Number(n) => (n.as_f64(), None),
        Value::Bool(b) => (Some(if *b { 1.0 } else { 0.0 }), None),
        Value::String(s) => {
            // Try to parse as number
            if let Ok(n) = s.parse::<f64>() {
                (Some(n), Some(s.clone()))
            } else {
                (None, Some(s.clone()))
            }
        }
        _ => (None, Some(value.to_string())),
    }
}

#[cfg(test)]
mod compression_tests {
    use super::*;

    fn gunzip(data: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut dec = flate2::read::GzDecoder::new(data);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).expect("gunzip");
        out
    }

    #[test]
    fn test_compress_none_passthrough() {
        let (out, enc) = compress_payload(b"hello".to_vec(), None);
        assert_eq!(out, b"hello");
        assert_eq!(enc, None);
    }

    #[test]
    fn test_compress_explicit_none_passthrough() {
        for s in ["none", "off", "false", "", "NONE"] {
            let (out, enc) = compress_payload(b"hello".to_vec(), Some(s));
            assert_eq!(out, b"hello", "for compression='{}'", s);
            assert_eq!(enc, None);
        }
    }

    #[test]
    fn test_compress_gzip_roundtrip() {
        // Large repetitive payload so compression is noticeable.
        let body = "kxn-scan-result-".repeat(500);
        let (out, enc) = compress_payload(body.as_bytes().to_vec(), Some("gzip"));
        assert_eq!(enc, Some("gzip"));
        assert!(
            out.len() < body.len() / 2,
            "gzip should compress repetitive payload significantly ({}→{})",
            body.len(),
            out.len()
        );
        assert_eq!(gunzip(&out), body.as_bytes());
    }

    #[test]
    fn test_compress_gzip_alias_gz() {
        let (out, enc) = compress_payload(b"x".to_vec(), Some("GZ"));
        assert_eq!(enc, Some("gzip"));
        assert_eq!(gunzip(&out), b"x");
    }

    #[test]
    fn test_compress_unknown_alg_passthrough() {
        let (out, enc) = compress_payload(b"hello".to_vec(), Some("xz"));
        assert_eq!(out, b"hello");
        assert_eq!(enc, None);
    }
}

#[cfg(test)]
mod save_outcome_tests {
    use super::*;

    /// A backend that refused the write must not be reported as a save. The
    /// caller used to be handed `Ok(())` whatever happened, print "results
    /// saved to 1 backend(s)", and exit 0 — while the only trace of the failure
    /// was a WARN below the default log level.
    #[test]
    fn a_refused_backend_is_a_failed_save() {
        let outcome = SaveOutcome {
            ok: 1,
            failures: vec![("s3".into(), "NoSuchBucket".into())],
        };
        assert!(outcome.failure_summary().contains("s3: NoSuchBucket"));
        assert!(outcome.into_result().is_err());
    }

    #[test]
    fn every_backend_accepting_is_a_success() {
        let outcome = SaveOutcome { ok: 3, failures: Vec::new() };
        assert_eq!(outcome.into_result().expect("no failure"), 3);
    }
}

#[cfg(test)]
mod parse_save_uri_tests {
    use super::parse_save_uri;

    #[test]
    fn loki_uris_select_the_loki_backend() {
        for uri in ["loki://loki.monitoring.svc:3100", "loki+https://loki.example.com"] {
            let cfg = parse_save_uri(uri).unwrap();
            assert_eq!(cfg.backend, "loki");
            assert_eq!(cfg.url, uri);
        }
    }

    #[test]
    fn cassandra_and_sql_server_uris_select_their_backends() {
        for (uri, backend) in [
            ("cassandra://kxn:pw@cassandra.kxn.svc:9042/kxn", "cassandra"),
            ("scylla://scylla.kxn.svc", "cassandra"),
            ("mssql://sa:pw@mssql.kxn.svc:1433/kxn", "mssql"),
            ("sqlserver://sa:pw@db.example", "mssql"),
        ] {
            assert_eq!(parse_save_uri(uri).unwrap().backend, backend, "{uri}");
        }
    }

    #[test]
    fn unknown_scheme_is_rejected() {
        assert!(parse_save_uri("nope://x").is_err());
    }

    #[test]
    fn unknown_scheme_error_hides_the_password() {
        let msg = parse_save_uri("postgre://kxn:S3cr3t-pw@db:5432/kxn").unwrap_err().to_string();
        assert!(!msg.contains("S3cr3t-pw"), "{msg}");
        assert!(msg.contains("postgre://***:***@db:5432/kxn"), "{msg}");
    }
}

#[cfg(test)]
mod redact_record_tests {
    use super::*;

    #[test]
    fn uri_credentials_in_the_object_are_masked_and_free_text_is_kept() {
        let mut r = ScanRecord {
            target: "http://u:pw@h".into(),
            provider: "http".into(),
            rule_name: "r".into(),
            rule_description: String::new(),
            level: 1,
            level_label: "warning".into(),
            object_type: "request".into(),
            object_content: serde_json::json!({
                "url": "http://kxnuser:S3cret-pw@nginx.svc/path?x=1",
                "nested": [{ "dsn": "postgresql://app:pg-pw@db:5432/app" }],
                "text": "see http://a:b c@d for details",
            }),
            error: true,
            messages: vec![],
            conditions: Value::Null,
            compliance: vec![],
            batch_id: "b".into(),
            timestamp: chrono::Utc::now(),
            tags: Default::default(),
        };
        redact_record(&mut r);
        let out = r.object_content.to_string();
        assert!(!out.contains("S3cret-pw") && !out.contains("pg-pw"), "{out}");
        assert_eq!(r.object_content["url"], "http://***:***@nginx.svc/path?x=1");
        assert_eq!(r.object_content["text"], "see http://a:b c@d for details");
        assert_eq!(r.target, "http://***:***@h");
    }
}

#[cfg(test)]
mod object_name_tests {
    use super::object_name;
    use serde_json::json;

    #[test]
    fn names_items_the_way_providers_do() {
        assert_eq!(object_name(&json!({"name": "api", "namespace": "web"})).as_deref(), Some("web/api"));
        assert_eq!(
            object_name(&json!({"namespace": "web", "pod": "api-1", "container": "app", "restart_count": 2})).as_deref(),
            Some("web/api-1/app")
        );
        assert_eq!(object_name(&json!({"namespace": "web", "phase": "Running", "count": 3})).as_deref(), Some("web/Running"));
        assert_eq!(object_name(&json!({"metadata": {"name": "n1"}})).as_deref(), Some("n1"));
        assert_eq!(object_name(&json!({"cpu": 3})), None);
    }
}

#[cfg(test)]
mod scan_count_tests {
    use super::*;

    #[test]
    fn one_record_per_count_under_kxn_scan() {
        let ts = chrono::Utc::now();
        let m = scan_count_metrics("my-cluster", "kubernetes", 778, 775, 3, 2, ts);
        let got: Vec<(&str, f64)> = m
            .iter()
            .map(|r| (r.metric_name.as_str(), r.value_num.unwrap()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("rules_total", 778.0),
                ("rules_passed", 775.0),
                ("rules_failed", 3.0),
                ("rules_not_evaluated", 2.0),
            ]
        );
        assert!(m.iter().all(|r| r.resource_type == "kxn_scan"
            && r.target == "my-cluster"
            && r.provider == "kubernetes"
            && r.timestamp == ts));
    }
}
