//! CloudWatch: the `metrics` object (`kxn top`, `kxn get aws metrics`).

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("metrics", |p, _| {
    Box::pin(p.cloudwatch_metrics())
})];

/// `monitoring.<region>.amazonaws.com`, `awsJson1.0`.
const CLOUDWATCH: Service = Service {
    env_id: "CLOUDWATCH",
    signing_name: "monitoring",
    host: Host::Regional("monitoring"),
};

/// One row per series of a GetMetricData answer: the query id gives the
/// kind, the label the instance, and the first value is the newest.
fn cloudwatch_rows(response: &Value, region: &str, queries: &[(&str, &str, &str)]) -> Vec<Value> {
    response["MetricDataResults"]
        .as_array()
        .map(|results| {
            results
                .iter()
                .filter_map(|r| {
                    let kind = queries.iter().find(|q| Some(q.0) == r["Id"].as_str())?.1;
                    let value = r["Values"].as_array()?.first()?.as_f64()?;
                    Some(json!({
                        "kind": kind,
                        "resource": r["Label"].as_str().unwrap_or("?"),
                        "location": region,
                        "cpu_pct": (value * 10.0).round() / 10.0,
                    }))
                })
                .collect()
        })
        .unwrap_or_default()
}

impl AwsProvider {
    /// Latest CPU of every EC2 and RDS instance of the region, from CloudWatch
    /// Metrics Insights queries (`SELECT AVG(CPUUtilization) … GROUP BY …`),
    /// which return one series per instance without listing them first.
    /// Read only on demand (`kxn top`, `kxn get … metrics`).
    async fn cloudwatch_metrics(&self) -> Result<Vec<Value>, ProviderError> {
        const QUERIES: &[(&str, &str, &str)] = &[
            (
                "ec2",
                "vm",
                r#"SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/EC2", InstanceId) GROUP BY InstanceId"#,
            ),
            (
                "rds",
                "rds",
                r#"SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/RDS", DBInstanceIdentifier) GROUP BY DBInstanceIdentifier"#,
            ),
        ];
        let end = chrono::Utc::now().timestamp();
        let body = json!({
            "StartTime": end - 900,
            "EndTime": end,
            "MetricDataQueries": QUERIES.iter().map(|(id, _, q)| json!({
                "Id": id, "Expression": q, "Period": 300, "ReturnData": true
            })).collect::<Vec<_>>(),
        });

        let response = self
            .json_call(
                &CLOUDWATCH,
                "1.0",
                "GraniteServiceVersion20100801.GetMetricData",
                &body,
            )
            .await?;
        Ok(cloudwatch_rows(&response, &self.region, QUERIES))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudwatch_rows_take_the_newest_value_per_series() {
        let response = json!({"MetricDataResults": [
            {"Id": "ec2", "Label": "i-0abc", "Values": [12.34, 50.0], "Timestamps": [2, 1], "StatusCode": "Complete"},
            {"Id": "rds", "Label": "prod-db", "Values": [], "StatusCode": "Complete"},
            {"Id": "rds", "Label": "app-db", "Values": [7.0], "StatusCode": "Complete"}
        ]});
        let q: &[(&str, &str, &str)] = &[("ec2", "vm", ""), ("rds", "rds", "")];
        let rows = cloudwatch_rows(&response, "eu-west-1", q);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["resource"], "i-0abc");
        assert_eq!(rows[0]["cpu_pct"], 12.3);
        assert_eq!(rows[1]["kind"], "rds");
    }
}
