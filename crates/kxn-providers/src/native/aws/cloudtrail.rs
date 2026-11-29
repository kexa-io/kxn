//! CloudTrail trails, through Cloud Control.

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::cloud_control(
    "cloudtrail",
    "AWS::CloudTrail::Trail",
    normalize_cloudtrail,
)];

fn normalize_cloudtrail(p: &Value) -> Option<Value> {
    Some(json!({
        "name": p.get("TrailName").cloned().unwrap_or(Value::Null),
        "arn": p.get("Arn").cloned().unwrap_or(Value::Null),
        "s3_bucket_name": p.get("S3BucketName").and_then(|v| v.as_str())?,
        "is_multi_region_trail": as_bool(p.get("IsMultiRegionTrail")?)?,
        "enable_log_file_validation": as_bool(p.get("EnableLogFileValidation")?)?,
        // DescribeTrails returns CloudWatchLogsLogGroupArn only for trails wired
        // to CloudWatch Logs; its absence is the answer "not wired", which is
        // exactly what `DIFFERENT ""` tests.
        "cloud_watch_logs_group_arn": p
            .get("CloudWatchLogsLogGroupArn")
            .and_then(|v| v.as_str())
            .unwrap_or_default(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_a_cloudtrail_trail() {
        let props = json!({
            "TrailName": "org-trail",
            "Arn": "arn:aws:cloudtrail:eu-west-3:123456789012:trail/org-trail",
            "S3BucketName": "aws-cloudtrail-logs-123456789012",
            "IsLogging": true,
            "IsMultiRegionTrail": true,
            "IncludeGlobalServiceEvents": true,
            "EnableLogFileValidation": true,
            "CloudWatchLogsLogGroupArn": "arn:aws:logs:eu-west-3:123456789012:log-group:ct:*"
        });
        let t = normalize("cloudtrail", &props).unwrap();
        assert_eq!(t["is_multi_region_trail"], json!(true));
        assert_eq!(t["enable_log_file_validation"], json!(true));
        assert_eq!(
            t["s3_bucket_name"],
            json!("aws-cloudtrail-logs-123456789012")
        );
        assert!(t["cloud_watch_logs_group_arn"]
            .as_str()
            .unwrap()
            .starts_with("arn:aws:logs:"));
    }

    /// No CloudWatch integration is an answer, not a hole: the trail is still
    /// served and `DIFFERENT ""` correctly reports it.
    #[test]
    fn a_trail_without_cloudwatch_is_still_served() {
        let t = normalize(
            "cloudtrail",
            &json!({
                "TrailName": "local",
                "S3BucketName": "b",
                "IsMultiRegionTrail": false,
                "EnableLogFileValidation": false
            }),
        )
        .unwrap();
        assert_eq!(t["cloud_watch_logs_group_arn"], json!(""));
        assert_eq!(t["is_multi_region_trail"], json!(false));
    }

    /// A trail whose payload lost `IsMultiRegionTrail` is dropped. Emitting it
    /// would let the engine read `""`, which is not `true`, and report a
    /// multi-region violation nobody can reproduce in the console.
    #[test]
    fn a_partially_read_trail_is_dropped_rather_than_scored() {
        let partial =
            json!({ "TrailName": "t", "S3BucketName": "b", "EnableLogFileValidation": true });
        assert!(normalize("cloudtrail", &partial).is_none());
    }
}
