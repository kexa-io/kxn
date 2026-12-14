//! CloudWatch: the `metrics` object (`kxn top`, `kxn get aws metrics`), log
//! groups (retention, KMS) and the CIS 4.x metric filters with their alarms.

use super::cloudtrail::log_group_from_arn;
use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("metrics", |p, _| Box::pin(p.cloudwatch_metrics())),
    AwsObject::native("aws_cloudwatch_log_group", |p, _| {
        Box::pin(p.gather_log_groups())
    }),
    AwsObject::native("aws_cloudwatch_cis_alarms", |p, _| {
        Box::pin(p.gather_cis_alarms())
    }),
];

/// `logs.<region>.amazonaws.com`, `awsJson1.1`.
const LOGS: Service = Service {
    env_id: "CLOUDWATCH_LOGS",
    signing_name: "logs",
    host: Host::Regional("logs"),
};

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

// ───────────────────────────── log groups ─────────────────────────────

fn log_group_object(g: &Value) -> Option<Value> {
    // DescribeLogGroups omits retentionInDays for a group that never expires
    // and kmsKeyId for one without a customer key: both absences are the
    // documented answer, so they are spelled out instead of left as holes.
    let retention = g.get("retentionInDays").and_then(as_u64);
    let kms = g
        .get("kmsKeyId")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    Some(json!({
        "name": g.get("logGroupName").and_then(|v| v.as_str())?,
        "arn": g.get("arn").cloned().unwrap_or(Value::Null),
        "never_expires": retention.is_none(),
        "retention_in_days": retention,
        "kms_key_id": kms,
        "kms_encrypted": !kms.is_empty(),
        "stored_bytes": g.get("storedBytes").and_then(as_u64).unwrap_or(0),
    }))
}

// ─────────────────────── CIS 4.x metric filters ───────────────────────

/// One CIS AWS Foundations v3.0.0 monitoring control: the field it fills and
/// the terms its documented filter pattern must contain. Patterns are
/// compared lowercased with spaces and quotes removed, so
/// `{ ($.eventName = "CreateTrail") }` and `{($.eventName=CreateTrail)}` match
/// alike; extra terms in a customer's pattern do not prevent a match.
const CIS_FILTERS: &[(&str, &[&str])] = &[
    (
        "unauthorized_api_calls",
        &[
            "$.errorcode=*unauthorizedoperation",
            "$.errorcode=accessdenied*",
        ],
    ),
    (
        "console_signin_without_mfa",
        &[
            "$.eventname=consolelogin",
            "$.additionaleventdata.mfaused!=yes",
        ],
    ),
    (
        "root_account_usage",
        &[
            "$.useridentity.type=root",
            "$.useridentity.invokedbynotexists",
            "$.eventtype!=awsserviceevent",
        ],
    ),
    (
        "iam_policy_changes",
        &[
            "$.eventname=deletegrouppolicy",
            "$.eventname=deleterolepolicy",
            "$.eventname=deleteuserpolicy",
            "$.eventname=putgrouppolicy",
            "$.eventname=putrolepolicy",
            "$.eventname=putuserpolicy",
            "$.eventname=createpolicy",
            "$.eventname=deletepolicy",
            "$.eventname=createpolicyversion",
            "$.eventname=deletepolicyversion",
            "$.eventname=attachrolepolicy",
            "$.eventname=detachrolepolicy",
            "$.eventname=attachuserpolicy",
            "$.eventname=detachuserpolicy",
            "$.eventname=attachgrouppolicy",
            "$.eventname=detachgrouppolicy",
        ],
    ),
    (
        "cloudtrail_config_changes",
        &[
            "$.eventname=createtrail",
            "$.eventname=updatetrail",
            "$.eventname=deletetrail",
            "$.eventname=startlogging",
            "$.eventname=stoplogging",
        ],
    ),
    (
        "console_authentication_failures",
        &[
            "$.eventname=consolelogin",
            "$.errormessage=failedauthentication",
        ],
    ),
    (
        "cmk_disable_or_deletion",
        &[
            "$.eventsource=kms.amazonaws.com",
            "$.eventname=disablekey",
            "$.eventname=schedulekeydeletion",
        ],
    ),
    (
        "s3_bucket_policy_changes",
        &[
            "$.eventsource=s3.amazonaws.com",
            "$.eventname=putbucketacl",
            "$.eventname=putbucketpolicy",
            "$.eventname=putbucketcors",
            "$.eventname=putbucketlifecycle",
            "$.eventname=putbucketreplication",
            "$.eventname=deletebucketpolicy",
            "$.eventname=deletebucketcors",
            "$.eventname=deletebucketlifecycle",
            "$.eventname=deletebucketreplication",
        ],
    ),
    (
        "aws_config_changes",
        &[
            "$.eventsource=config.amazonaws.com",
            "$.eventname=stopconfigurationrecorder",
            "$.eventname=deletedeliverychannel",
            "$.eventname=putdeliverychannel",
            "$.eventname=putconfigurationrecorder",
        ],
    ),
    (
        "security_group_changes",
        &[
            "$.eventname=authorizesecuritygroupingress",
            "$.eventname=authorizesecuritygroupegress",
            "$.eventname=revokesecuritygroupingress",
            "$.eventname=revokesecuritygroupegress",
            "$.eventname=createsecuritygroup",
            "$.eventname=deletesecuritygroup",
        ],
    ),
    (
        "nacl_changes",
        &[
            "$.eventname=createnetworkacl",
            "$.eventname=createnetworkaclentry",
            "$.eventname=deletenetworkacl",
            "$.eventname=deletenetworkaclentry",
            "$.eventname=replacenetworkaclentry",
            "$.eventname=replacenetworkaclassociation",
        ],
    ),
    (
        "network_gateway_changes",
        &[
            "$.eventname=createcustomergateway",
            "$.eventname=deletecustomergateway",
            "$.eventname=attachinternetgateway",
            "$.eventname=createinternetgateway",
            "$.eventname=deleteinternetgateway",
            "$.eventname=detachinternetgateway",
        ],
    ),
    (
        "route_table_changes",
        &[
            "$.eventname=createroute",
            "$.eventname=createroutetable",
            "$.eventname=replaceroute",
            "$.eventname=replaceroutetableassociation",
            "$.eventname=deleteroutetable",
            "$.eventname=deleteroute",
            "$.eventname=disassociateroutetable",
        ],
    ),
    (
        "vpc_changes",
        &[
            "$.eventname=createvpc",
            "$.eventname=deletevpc",
            "$.eventname=modifyvpcattribute",
            "$.eventname=acceptvpcpeeringconnection",
            "$.eventname=createvpcpeeringconnection",
            "$.eventname=deletevpcpeeringconnection",
            "$.eventname=rejectvpcpeeringconnection",
            "$.eventname=attachclassiclinkvpc",
            "$.eventname=detachclassiclinkvpc",
            "$.eventname=disablevpcclassiclink",
            "$.eventname=enablevpcclassiclink",
        ],
    ),
    (
        "organizations_changes",
        &[
            "$.eventsource=organizations.amazonaws.com",
            "$.eventname=accepthandshake",
            "$.eventname=attachpolicy",
            "$.eventname=createaccount",
            "$.eventname=createorganizationalunit",
            "$.eventname=createpolicy",
            "$.eventname=declinehandshake",
            "$.eventname=deleteorganization",
            "$.eventname=deleteorganizationalunit",
            "$.eventname=deletepolicy",
            "$.eventname=detachpolicy",
            "$.eventname=disablepolicytype",
            "$.eventname=enablepolicytype",
            "$.eventname=inviteaccounttoorganization",
            "$.eventname=leaveorganization",
            "$.eventname=moveaccount",
            "$.eventname=removeaccountfromorganization",
            "$.eventname=updatepolicy",
            "$.eventname=updateorganizationalunit",
        ],
    ),
];

fn squash(pattern: &str) -> String {
    pattern
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
        .flat_map(char::to_lowercase)
        .collect()
}

/// A metric filter and the metric it feeds.
struct Filter {
    pattern: String,
    metrics: Vec<(String, String)>,
}

/// (namespace, metric) pairs that have an alarm with at least one action.
fn alarmed_metrics(alarms: &[Value]) -> std::collections::HashSet<(String, String)> {
    alarms
        .iter()
        .filter(|a| !members(a.get("AlarmActions")).is_empty())
        .filter(|a| a.get("ActionsEnabled").and_then(as_bool) != Some(false))
        .filter_map(|a| {
            Some((
                a.get("Namespace")?.as_str()?.to_string(),
                a.get("MetricName")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

/// The CIS 4.x row: each control is met when some filter on a monitored log
/// group carries its terms and feeds a metric with an alarm.
fn cis_alarms_object(
    region: &str,
    groups: &[String],
    filters: &[Filter],
    alarms: &[Value],
) -> Value {
    let alarmed = alarmed_metrics(alarms);
    let mut row = Map::new();
    row.insert("region".into(), json!(region));
    row.insert("monitored_log_groups".into(), json!(groups));
    for (field, terms) in CIS_FILTERS {
        let met = filters.iter().any(|f| {
            let p = squash(&f.pattern);
            terms.iter().all(|t| p.contains(t)) && f.metrics.iter().any(|m| alarmed.contains(m))
        });
        row.insert((*field).into(), json!(met));
    }
    Value::Object(row)
}

impl AwsProvider {
    async fn logs_call(&self, op: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(&LOGS, "1.1", &format!("Logs_20140328.{op}"), &body)
            .await
    }

    /// Every page of a `nextToken`-paginated Logs listing.
    async fn logs_list(
        &self,
        op: &str,
        key: &str,
        body: Value,
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut b = body.clone();
            if let Some(t) = &token {
                b["nextToken"] = json!(t);
            }
            let page = self.logs_call(op, b).await?;
            out.extend(
                page.get(key)
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
            );
            token = page
                .get("nextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_log_groups(&self) -> Result<Vec<Value>, ProviderError> {
        let groups = self
            .logs_list("DescribeLogGroups", "logGroups", json!({}))
            .await?;
        Ok(groups.iter().filter_map(log_group_object).collect())
    }

    /// CIS 4.1–4.15. The log groups that count are those of multi-region,
    /// logging trails recording every management event, as CIS prescribes.
    /// When those groups live in another region, this region cannot answer:
    /// no row is returned (the rules are then not evaluated) rather than a row
    /// claiming nothing is monitored.
    async fn gather_cis_alarms(&self) -> Result<Vec<Value>, ProviderError> {
        let trails = self.cloudtrail_trails().await?;
        let candidates: Vec<(String, String)> = trails
            .iter()
            .filter(|t| {
                t["is_multi_region_trail"] == json!(true)
                    && t["is_logging"] == json!(true)
                    && t["records_all_management_events"] == json!(true)
            })
            .filter_map(|t| log_group_from_arn(t["cloud_watch_logs_group_arn"].as_str()?))
            .collect();
        let here: Vec<String> = candidates
            .iter()
            .filter(|(r, _)| *r == self.region)
            .map(|(_, n)| n.clone())
            .collect();
        if here.is_empty() && !candidates.is_empty() {
            tracing::warn!(
                regions = ?candidates.iter().map(|c| &c.0).collect::<Vec<_>>(),
                "AWS: the CloudTrail log groups are in another region; scan that region for CIS 4.x"
            );
            return Ok(Vec::new());
        }

        let mut filters = Vec::new();
        for group in &here {
            for f in self
                .logs_list(
                    "DescribeMetricFilters",
                    "metricFilters",
                    json!({ "logGroupName": group }),
                )
                .await?
            {
                filters.push(Filter {
                    pattern: f
                        .get("filterPattern")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    metrics: f
                        .get("metricTransformations")
                        .and_then(|v| v.as_array())
                        .into_iter()
                        .flatten()
                        .filter_map(|m| {
                            Some((
                                m.get("metricNamespace")?.as_str()?.to_string(),
                                m.get("metricName")?.as_str()?.to_string(),
                            ))
                        })
                        .collect(),
                });
            }
        }

        let mut alarms = Vec::new();
        let mut token: Option<String> = None;
        if !filters.is_empty() {
            loop {
                let mut params = vec![("MaxRecords", "100".to_string())];
                if let Some(t) = &token {
                    params.push(("NextToken", t.clone()));
                }
                let doc = self
                    .query_call(&CLOUDWATCH, "2010-08-01", "DescribeAlarms", &params)
                    .await?;
                let result = doc.get("DescribeAlarmsResult");
                alarms.extend(
                    members(result.and_then(|r| r.get("MetricAlarms")))
                        .into_iter()
                        .cloned(),
                );
                token = result
                    .and_then(|r| r.get("NextToken"))
                    .and_then(|v| v.as_str())
                    .filter(|t| !t.is_empty())
                    .map(String::from);
                if token.is_none() {
                    break;
                }
            }
        }
        Ok(vec![cis_alarms_object(
            &self.region,
            &here,
            &filters,
            &alarms,
        )])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DescribeLogGroups example of the CloudWatch Logs API reference:
    /// https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DescribeLogGroups.html
    #[test]
    fn a_log_group_without_retention_never_expires() {
        let g = log_group_object(
            &json!({"arn": "arn:aws:logs:us-east-1:123456789012:log-group:my-log-group-1:*",
            "creationTime": 1393545600000u64, "logGroupName": "my-log-group-1",
            "metricFilterCount": 0, "retentionInDays": 14, "storedBytes": 0}),
        )
        .unwrap();
        assert_eq!(g["never_expires"], json!(false));
        assert_eq!(g["retention_in_days"], json!(14));
        assert_eq!(g["kms_encrypted"], json!(false));
        let g = log_group_object(&json!({"logGroupName": "forever", "kmsKeyId": "arn:aws:kms:k"}))
            .unwrap();
        assert_eq!(g["never_expires"], json!(true));
        assert_eq!(g["kms_encrypted"], json!(true));
    }

    /// The patterns printed in the CIS AWS Foundations Benchmark v3.0.0
    /// remediation steps of 4.1 and 4.3.
    #[test]
    fn cis_patterns_need_a_matching_filter_and_an_alarm() {
        let filters = vec![
            Filter {
                pattern: r#"{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") && ($.sourceIPAddress!="delivery.logs.amazonaws.com") && ($.eventName!="HeadBucket") }"#.into(),
                metrics: vec![("CISBenchmark".into(), "unauthorized_api_calls_metric".into())],
            },
            Filter {
                pattern: r#"{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }"#.into(),
                metrics: vec![("CISBenchmark".into(), "root_usage".into())],
            },
        ];
        let alarms = vec![json!({"AlarmName": "a", "Namespace": "CISBenchmark",
            "MetricName": "unauthorized_api_calls_metric",
            "AlarmActions": {"member": "arn:aws:sns:us-east-1:1:alerts"}})];
        let row = cis_alarms_object("us-east-1", &["ct".into()], &filters, &alarms);
        assert_eq!(row["unauthorized_api_calls"], json!(true));
        // The root filter exists but no alarm watches its metric.
        assert_eq!(row["root_account_usage"], json!(false));
        assert_eq!(row["vpc_changes"], json!(false));
        assert_eq!(row.as_object().unwrap().len(), 2 + CIS_FILTERS.len());
    }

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
