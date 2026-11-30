use anyhow::{Context, Result};
use kxn_rules::SaveConfig;

use super::{MetricRecord, ScanRecord};

/// Save scan results + metrics to InfluxDB v2.
///
/// URL format: influxdb://host:8086/bucket
/// Auth: INFLUXDB_TOKEN and INFLUXDB_ORG env vars
pub async fn save(
    config: &SaveConfig,
    records: &[ScanRecord],
    metrics: &[MetricRecord],
) -> Result<()> {
    let (base_url, bucket) = parse_url(&config.url)?;
    let token = std::env::var("INFLUXDB_TOKEN")
        .context("INFLUXDB_TOKEN env var required for InfluxDB")?;
    let org = std::env::var("INFLUXDB_ORG")
        .context("INFLUXDB_ORG env var required for InfluxDB")?;
    let client = crate::alerts::shared_client();

    let mut lines = String::new();

    // Scan results as line protocol
    for r in records {
        if config.only_errors && !r.error {
            continue;
        }
        lines.push_str(&scan_line(r));
        lines.push('\n');
    }

    // Metrics as line protocol
    for m in metrics {
        if let Some(line) = metric_line(m) {
            lines.push_str(&line);
            lines.push('\n');
        }
    }

    if lines.is_empty() {
        return Ok(());
    }

    let url = format!(
        "{}/api/v2/write?org={}&bucket={}&precision=ns",
        base_url,
        urlencoding::encode(&org),
        urlencoding::encode(&bucket),
    );

    let resp = client
        .post(&url)
        .header("Authorization", format!("Token {}", token))
        .header("Content-Type", "text/plain")
        .body(lines)
        .send()
        .await
        .context("InfluxDB write request failed")?;
    super::check_http_response(resp, "InfluxDB write").await
}

/// `kxn_scan,provider=..,target=..,rule=..[,object_type=..][,object=..] level=2i,error=true <ns>`
fn scan_line(r: &ScanRecord) -> String {
    let mut tags = format!(
        "kxn_scan,provider={},target={},rule={}",
        escape_tag(&r.provider),
        escape_tag(&r.target),
        escape_tag(&r.rule_name),
    );
    // An empty tag value is invalid line protocol and fails the whole write.
    if !r.object_type.is_empty() {
        tags.push_str(&format!(",object_type={}", escape_tag(&r.object_type)));
    }
    // The object, so that two violations of one rule on two pods are two
    // series: as one series at one timestamp, InfluxDB kept only the last
    // of them (56 violations stored as 8 points).
    if let Some(object) = super::object_name(&r.object_content) {
        tags.push_str(&format!(",object={}", escape_tag(&object)));
    }
    format!(
        "{} level={}i,error={} {}",
        tags,
        r.level,
        r.error,
        r.timestamp.timestamp_nanos_opt().unwrap_or(0),
    )
}

/// One point per numeric metric. NaN and infinities are not valid field
/// values: one of them made InfluxDB refuse the whole batch.
fn metric_line(m: &MetricRecord) -> Option<String> {
    let val = m.value_num.filter(|v| v.is_finite())?;
    // Same reason as the scan `object` tag: 14 pods' `restart_count` are
    // otherwise one point.
    let object = m
        .object
        .as_deref()
        .map(|o| format!(",object={}", escape_tag(o)))
        .unwrap_or_default();
    Some(format!(
        "kxn_metric,provider={},target={},resource={}{} {}={} {}",
        escape_tag(&m.provider),
        escape_tag(&m.target),
        escape_tag(&m.resource_type),
        object,
        escape_field(&m.metric_name),
        val,
        m.timestamp.timestamp_nanos_opt().unwrap_or(0),
    ))
}

fn parse_url(url: &str) -> Result<(String, String)> {
    let rest = url
        .strip_prefix("influxdb://")
        .context("Invalid InfluxDB URI")?;
    let (host_port, bucket) = rest
        .split_once('/')
        .unwrap_or((rest, "kxn"));
    let base = format!("http://{}", host_port);
    let bucket = if bucket.is_empty() { "kxn" } else { bucket };
    Ok((base, bucket.to_string()))
}

/// Escape tag values for InfluxDB line protocol.
fn escape_tag(s: &str) -> String {
    // A backslash first, so the ones added below are not doubled; a newline
    // would end the line.
    s.replace('\\', "\\\\")
        .replace(['\n', '\r'], " ")
        .replace(' ', "\\ ")
        .replace(',', "\\,")
        .replace('=', "\\=")
}

/// Escape field keys for InfluxDB line protocol.
fn escape_field(s: &str) -> String {
    s.replace([' ', ',', '='], "_")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &str) -> ScanRecord {
        ScanRecord {
            target: "k8s-cluster".into(),
            provider: "kubernetes".into(),
            rule_name: "k8s-sa-no-default".into(),
            rule_description: String::new(),
            level: 2,
            level_label: "error".into(),
            object_type: "pods".into(),
            object_content: serde_json::json!({ "name": name, "namespace": "web" }),
            error: true,
            messages: vec![],
            conditions: serde_json::Value::Null,
            compliance: vec![],
            batch_id: "b".into(),
            timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
            tags: Default::default(),
        }
    }

    #[test]
    fn two_pods_breaking_one_rule_are_two_series() {
        let a = scan_line(&record("api"));
        let b = scan_line(&record("db"));
        assert_ne!(a.split(' ').next(), b.split(' ').next());
        assert_eq!(
            a,
            "kxn_scan,provider=kubernetes,target=k8s-cluster,rule=k8s-sa-no-default,object_type=pods,object=web/api level=2i,error=true 1700000000000000000"
        );
    }

    #[test]
    fn no_empty_tag_when_the_object_has_no_name() {
        let mut r = record("x");
        r.object_content = serde_json::json!({ "cpu": 3 });
        r.object_type = String::new();
        let line = scan_line(&r);
        assert!(!line.contains("object"), "{line}");
    }

    #[test]
    fn non_finite_metrics_are_skipped() {
        let m = MetricRecord {
            target: "t".into(),
            provider: "p".into(),
            resource_type: "r".into(),
            metric_name: "m".into(),
            value_num: Some(f64::NAN),
            value_str: None,
            timestamp: chrono::Utc::now(),
            object: Some("web/api".into()),
        };
        assert!(metric_line(&m).is_none());
        assert!(metric_line(&MetricRecord { value_num: Some(1.5), ..m }).unwrap().contains(",object=web/api m=1.5 "));
    }

    #[test]
    fn tag_escaping() {
        assert_eq!(escape_tag("a b,c=d\\e"), "a\\ b\\,c\\=d\\\\e");
    }
}
