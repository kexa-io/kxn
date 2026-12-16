//! CloudTrail: trails with their logging status and event selectors, the
//! region-level answer "is there a multi-region trail recording every
//! management event", and the exposure of each trail's S3 bucket.
//!
//! Native `awsJson1.1` API (`cloudtrail.<region>.amazonaws.com`): the
//! CloudFormation schema has no logging status (`IsLogging` is write-only) and
//! no shadow trails, so a multi-region trail created in another region would
//! be invisible from this one.

use futures::stream::{self, StreamExt, TryStreamExt};

use super::prelude::*;
use super::restjson::is_aws_error;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("cloudtrail", |p, _| Box::pin(p.gather_cloudtrail_trails())),
    AwsObject::native("aws_cloudtrail_region", |p, _| {
        Box::pin(p.gather_cloudtrail_region())
    }),
    AwsObject::native("aws_cloudtrail_bucket", |p, _| {
        Box::pin(p.gather_cloudtrail_buckets())
    }),
];

const CLOUDTRAIL: Service = Service {
    env_id: "CLOUDTRAIL",
    signing_name: "cloudtrail",
    host: Host::Regional("cloudtrail"),
};
const TARGET: &str = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101";

/// What a trail's event selectors record.
#[derive(Debug, Default, PartialEq)]
struct Recording {
    all_management_events: bool,
    s3_object_writes_all_buckets: bool,
    s3_object_reads_all_buckets: bool,
}

/// `["arn:aws:s3"]` or `["arn:aws:s3:::"]` (any partition) is "every bucket".
fn every_s3_bucket(values: &[&str]) -> bool {
    values.iter().any(|v| {
        let v = v.trim_end_matches(":::");
        v.starts_with("arn:") && v.ends_with(":s3") && v.matches(':').count() == 2
    })
}

fn strs(v: Option<&Value>) -> Vec<&str> {
    v.and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|s| s.as_str()).collect())
        .unwrap_or_default()
}

/// Reads both the basic `EventSelectors` and the `AdvancedEventSelectors` of
/// a GetEventSelectors answer (a trail has one kind or the other).
fn recording(selectors: &Value) -> Recording {
    let mut r = Recording::default();
    for s in selectors
        .get("EventSelectors")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let rw = s
            .get("ReadWriteType")
            .and_then(|v| v.as_str())
            .unwrap_or("All");
        if s.get("IncludeManagementEvents") == Some(&Value::Bool(true)) && rw == "All" {
            r.all_management_events = true;
        }
        let s3_all = s
            .get("DataResources")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .any(|d| {
                d.get("Type").and_then(|v| v.as_str()) == Some("AWS::S3::Object")
                    && every_s3_bucket(&strs(d.get("Values")))
            });
        if s3_all {
            r.s3_object_writes_all_buckets |= rw == "All" || rw == "WriteOnly";
            r.s3_object_reads_all_buckets |= rw == "All" || rw == "ReadOnly";
        }
    }
    for s in selectors
        .get("AdvancedEventSelectors")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
    {
        let fields: Vec<&Value> = s
            .get("FieldSelectors")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        let field = |name: &str| {
            fields
                .iter()
                .find(|f| f.get("Field").and_then(|v| v.as_str()) == Some(name))
        };
        let equals = |name: &str| field(name).map(|f| strs(f.get("Equals")));
        // A selector narrowed by readOnly records only reads or only writes;
        // any other narrowing (an event name, a resource ARN) records less
        // than "everything".
        let narrowed = fields.iter().any(|f| {
            !matches!(
                f.get("Field").and_then(|v| v.as_str()),
                Some("eventCategory" | "resources.type" | "readOnly")
            )
        });
        let read_only = equals("readOnly");
        let records_reads = read_only.as_ref().is_none_or(|v| v.contains(&"true"));
        let records_writes = read_only.as_ref().is_none_or(|v| v.contains(&"false"));
        let category = equals("eventCategory").unwrap_or_default();
        if category.contains(&"Management") && read_only.is_none() && !narrowed {
            r.all_management_events = true;
        }
        if category.contains(&"Data")
            && equals("resources.type")
                .unwrap_or_default()
                .contains(&"AWS::S3::Object")
            && !narrowed
        {
            r.s3_object_writes_all_buckets |= records_writes;
            r.s3_object_reads_all_buckets |= records_reads;
        }
    }
    r
}

/// `arn:aws:logs:<region>:<account>:log-group:<name>:*` → (region, name).
pub(super) fn log_group_from_arn(arn: &str) -> Option<(String, String)> {
    let region = arn.split(':').nth(3)?.to_string();
    let name = arn.split_once(":log-group:")?.1;
    let name = name.strip_suffix(":*").unwrap_or(name);
    (!name.is_empty()).then(|| (region, name.to_string()))
}

fn trail_object(t: &Value, status: &Value, selectors: &Value) -> Option<Value> {
    let rec = recording(selectors);
    let kms = t
        .get("KmsKeyId")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    Some(json!({
        "name": t.get("Name").and_then(|v| v.as_str())?,
        "arn": t.get("TrailARN").cloned().unwrap_or(Value::Null),
        "home_region": t.get("HomeRegion").cloned().unwrap_or(Value::Null),
        // A trail must deliver somewhere; a read without a bucket is partial.
        "s3_bucket_name": t.get("S3BucketName").and_then(|v| v.as_str())?,
        "is_multi_region_trail": as_bool(t.get("IsMultiRegionTrail")?)?,
        "enable_log_file_validation": as_bool(t.get("LogFileValidationEnabled")?)?,
        "include_global_service_events": t.get("IncludeGlobalServiceEvents").and_then(as_bool).unwrap_or(false),
        "is_organization_trail": t.get("IsOrganizationTrail").and_then(as_bool).unwrap_or(false),
        // DescribeTrails returns these two only when they are set; their
        // absence is the documented answer "not wired" / "SSE-S3 only".
        "cloud_watch_logs_group_arn": t.get("CloudWatchLogsLogGroupArn").and_then(|v| v.as_str()).unwrap_or_default(),
        "kms_key_id": kms,
        "kms_encrypted": !kms.is_empty(),
        "is_logging": as_bool(status.get("IsLogging")?)?,
        "insights_enabled": t.get("HasInsightSelectors").and_then(as_bool).unwrap_or(false),
        "records_all_management_events": rec.all_management_events,
        "s3_object_writes_all_buckets": rec.s3_object_writes_all_buckets,
        "s3_object_reads_all_buckets": rec.s3_object_reads_all_buckets,
    }))
}

/// The region-level CIS 3.1 / 3.8 / 3.9 answers from every trail seen here.
fn region_object(region: &str, trails: &[Value]) -> Value {
    let good: Vec<&Value> = trails
        .iter()
        .filter(|t| t["is_multi_region_trail"] == json!(true) && t["is_logging"] == json!(true))
        .collect();
    let any = |field: &str| good.iter().any(|t| t[field] == json!(true));
    json!({
        "region": region,
        "trail_count": trails.len(),
        "logging_trail_count": trails.iter().filter(|t| t["is_logging"] == json!(true)).count(),
        "multi_region_trail_logging": !good.is_empty(),
        "multi_region_trail_all_management_events": any("records_all_management_events"),
        "s3_object_writes_all_buckets": any("s3_object_writes_all_buckets"),
        "s3_object_reads_all_buckets": any("s3_object_reads_all_buckets"),
    })
}

impl AwsProvider {
    async fn cloudtrail_call(&self, op: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(&CLOUDTRAIL, "1.1", &format!("{TARGET}.{op}"), &body)
            .await
    }

    /// Every trail visible from this region (shadow trails of multi-region
    /// trails included), with status and selectors, once per scan.
    pub(super) async fn cloudtrail_trails(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("cloudtrail.trails", || async {
            let list = self
                .cloudtrail_call("DescribeTrails", json!({ "includeShadowTrails": true }))
                .await?;
            let trails: Vec<Value> = list
                .get("trailList")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let rows: Vec<Option<Value>> = stream::iter(trails)
                .map(|t| async move {
                    let id = t
                        .get("TrailARN")
                        .or_else(|| t.get("Name"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let status = self
                        .cloudtrail_call("GetTrailStatus", json!({ "Name": id }))
                        .await?;
                    let selectors = self
                        .cloudtrail_call("GetEventSelectors", json!({ "TrailName": id }))
                        .await?;
                    Ok::<_, ProviderError>(trail_object(&t, &status, &selectors))
                })
                .buffer_unordered(self.concurrency)
                .try_collect()
                .await?;
            let total = rows.len();
            let mut kept: Vec<Value> = rows.into_iter().flatten().collect();
            if kept.len() < total {
                tracing::warn!(
                    dropped = total - kept.len(),
                    "AWS: dropped CloudTrail trails without every field the rules read"
                );
            }
            kept.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            Ok(kept)
        })
        .await
    }

    async fn gather_cloudtrail_trails(&self) -> Result<Vec<Value>, ProviderError> {
        Ok(self.cloudtrail_trails().await?.as_ref().clone())
    }

    async fn gather_cloudtrail_region(&self) -> Result<Vec<Value>, ProviderError> {
        let trails = self.cloudtrail_trails().await?;
        Ok(vec![region_object(&self.region, &trails)])
    }

    /// One row per trail bucket this scan can read. A bucket in another
    /// account or region cannot be read from here (AccessDenied,
    /// PermanentRedirect); it is left out with a warning, never reported as
    /// private or public on a guess.
    async fn gather_cloudtrail_buckets(&self) -> Result<Vec<Value>, ProviderError> {
        let trails = self.cloudtrail_trails().await?;
        let mut out = Vec::new();
        for t in trails.iter() {
            let bucket = t["s3_bucket_name"].as_str().unwrap_or_default();
            let summary = match self.s3_bucket_summary(bucket).await {
                Ok(Some(s)) => s,
                Ok(None) => {
                    tracing::warn!(bucket, "AWS: CloudTrail bucket does not exist");
                    continue;
                }
                Err(e)
                    if matches!(e, ProviderError::Auth(_))
                        || is_aws_error(&e, "PermanentRedirect")
                        || is_aws_error(&e, "AuthorizationHeaderMalformed") =>
                {
                    tracing::warn!(bucket, error = %e, "AWS: CloudTrail bucket not readable from this account and region");
                    continue;
                }
                Err(e) => return Err(e),
            };
            out.push(json!({
                "trail": t["name"],
                "bucket": bucket,
                "is_public": summary["is_public"],
                "logging_enabled": summary["logging_enabled"],
                "object_lock_enabled": summary["object_lock_enabled"],
                "mfa_delete_enabled": summary["mfa_delete_enabled"],
            }));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeTrails, GetTrailStatus and GetEventSelectors examples from the
    /// CloudTrail API reference:
    /// https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html
    /// https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetEventSelectors.html
    #[test]
    fn reads_a_documented_trail() {
        let trail = json!({
            "IncludeGlobalServiceEvents": true, "IsOrganizationTrail": false,
            "Name": "my-trail", "TrailARN": "arn:aws:cloudtrail:us-east-2:123456789012:trail/my-trail",
            "LogFileValidationEnabled": false, "IsMultiRegionTrail": false,
            "HasCustomEventSelectors": false, "S3BucketName": "amzn-s3-demo-bucket",
            "HomeRegion": "us-east-2"
        });
        let status = json!({"IsLogging": true, "LatestDeliveryTime": 1700000000.0});
        let selectors = json!({"TrailARN": "arn:…", "EventSelectors": [{
            "ReadWriteType": "All", "IncludeManagementEvents": true,
            "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}]}]});
        let t = trail_object(&trail, &status, &selectors).unwrap();
        assert_eq!(t["is_logging"], json!(true));
        assert_eq!(t["kms_encrypted"], json!(false));
        assert_eq!(t["cloud_watch_logs_group_arn"], json!(""));
        assert_eq!(t["records_all_management_events"], json!(true));
        assert_eq!(t["s3_object_writes_all_buckets"], json!(true));
        assert_eq!(t["s3_object_reads_all_buckets"], json!(true));

        // A trail whose status lost IsLogging is dropped, not scored.
        assert!(trail_object(&trail, &json!({}), &selectors).is_none());
    }

    #[test]
    fn write_only_management_events_are_not_all_of_them() {
        let r = recording(&json!({"EventSelectors": [{
            "ReadWriteType": "WriteOnly", "IncludeManagementEvents": true,
            "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::"]}]}]}));
        assert!(!r.all_management_events);
        assert!(r.s3_object_writes_all_buckets);
        assert!(!r.s3_object_reads_all_buckets);
        // A single bucket is not every bucket.
        let r = recording(&json!({"EventSelectors": [{"ReadWriteType": "All",
            "IncludeManagementEvents": false,
            "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3:::b/"]}]}]}));
        assert!(!r.s3_object_writes_all_buckets);
    }

    /// The advanced selectors of the GetEventSelectors example.
    #[test]
    fn reads_advanced_event_selectors() {
        let r = recording(&json!({"AdvancedEventSelectors": [
            {"Name": "Management events", "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Management"]}]},
            {"Name": "S3 writes", "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                {"Field": "readOnly", "Equals": ["false"]}]}
        ]}));
        assert!(r.all_management_events);
        assert!(r.s3_object_writes_all_buckets);
        assert!(!r.s3_object_reads_all_buckets);
    }

    #[test]
    fn the_region_needs_a_logging_multi_region_trail() {
        let off = json!({"is_multi_region_trail": true, "is_logging": false,
            "records_all_management_events": true});
        let on = json!({"is_multi_region_trail": true, "is_logging": true,
            "records_all_management_events": true, "s3_object_writes_all_buckets": false});
        let r = region_object("us-east-1", std::slice::from_ref(&off));
        assert_eq!(r["multi_region_trail_logging"], json!(false));
        let r = region_object("us-east-1", &[off, on]);
        assert_eq!(r["multi_region_trail_all_management_events"], json!(true));
        assert_eq!(r["s3_object_writes_all_buckets"], json!(false));
        assert_eq!(r["trail_count"], json!(2));
    }

    #[test]
    fn log_group_arns_split_into_region_and_name() {
        assert_eq!(
            log_group_from_arn("arn:aws:logs:eu-west-3:123456789012:log-group:CloudTrail/logs:*"),
            Some(("eu-west-3".to_string(), "CloudTrail/logs".to_string()))
        );
        assert_eq!(
            log_group_from_arn("arn:aws:logs:eu-west-3:1:log-group::*"),
            None
        );
    }
}
