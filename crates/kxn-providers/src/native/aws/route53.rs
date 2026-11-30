//! Route 53 hosted zones (REST-XML API 2013-04-01, global endpoint), with
//! their DNS query logging configuration and DNSSEC signing status.
//!
//! API reference: <https://docs.aws.amazon.com/Route53/latest/APIReference/>.

use super::prelude::*;

const ROUTE53: Service = Service {
    env_id: "ROUTE_53",
    signing_name: "route53",
    host: Host::Global {
        host: "route53.amazonaws.com",
        signing_region: "us-east-1",
    },
};
const API: &str = "/2013-04-01";

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("aws_route53_hosted_zone", |p, _| {
    Box::pin(p.gather_hosted_zones())
})];

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

/// `/hostedzone/Z123` → `Z123`.
fn zone_id(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
}

/// One hosted zone, its query logging configurations and — public zones
/// only, DNSSEC does not apply to private zones — its `GetDNSSEC` answer.
fn normalize_zone(zone: &Value, query_logs: usize, dnssec: Option<&Value>) -> Option<Value> {
    let private = as_bool(zone.pointer("/Config/PrivateZone")?)?;
    let signing = dnssec.map(|d| {
        d.pointer("/Status/ServeSignature")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    });
    Some(json!({
        "id": zone_id(s(zone, "Id")),
        "name": s(zone, "Name"),
        "private_zone": private,
        "query_logging_enabled": query_logs > 0,
        // `SIGNING`, `NOT_SIGNING`, `DELETING`, `ACTION_NEEDED`…; null for a
        // private zone.
        "dnssec_status": signing,
        "dnssec_signing": signing.as_deref().map(|s| s == "SIGNING"),
    }))
}

impl AwsProvider {
    async fn route53_get(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Value, ProviderError> {
        let text = self.rest_call(&ROUTE53, "GET", path, query).await?;
        parse_xml(&text)
            .ok_or_else(|| ProviderError::Api(format!("Route 53 GET {path}: unparseable XML")))
    }

    async fn gather_hosted_zones(&self) -> Result<Vec<Value>, ProviderError> {
        let mut zones: Vec<Value> = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut query = vec![("maxitems".to_string(), "100".to_string())];
            if let Some(m) = &marker {
                query.push(("marker".to_string(), m.clone()));
            }
            let page = self
                .route53_get(&format!("{API}/hostedzone"), &query)
                .await?;
            zones.extend(
                repeated(page.get("HostedZones"), "HostedZone")
                    .into_iter()
                    .cloned(),
            );
            let truncated = page.get("IsTruncated").and_then(as_bool).unwrap_or(false);
            marker = page
                .get("NextMarker")
                .and_then(|v| v.as_str())
                .filter(|m| truncated && !m.is_empty())
                .map(String::from);
            if marker.is_none() {
                break;
            }
        }
        let rows = self
            .fan_out(zones, |zone| async move {
                let id = zone_id(s(&zone, "Id")).to_string();
                let logs = self
                    .route53_get(
                        &format!("{API}/queryloggingconfig"),
                        &[("hostedzoneid".to_string(), id.clone())],
                    )
                    .await?;
                // Counted by `HostedZoneId` as well as filtered by the query,
                // so a server that ignores the filter cannot lend one zone's
                // logging to every other zone.
                let log_count = repeated(logs.get("QueryLoggingConfigs"), "QueryLoggingConfig")
                    .into_iter()
                    .filter(|c| zone_id(s(c, "HostedZoneId")) == id)
                    .count();
                let private = zone.pointer("/Config/PrivateZone").and_then(as_bool);
                let dnssec = if private == Some(false) {
                    Some(
                        self.route53_get(&format!("{API}/hostedzone/{id}/dnssec"), &[])
                            .await?,
                    )
                } else {
                    None
                };
                Ok::<_, ProviderError>(normalize_zone(&zone, log_count, dnssec.as_ref()))
            })
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ListHostedZones`, `ListQueryLoggingConfigs` and `GetDNSSEC` examples of
    /// <https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHostedZones.html>,
    /// <https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListQueryLoggingConfigs.html>,
    /// <https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetDNSSEC.html>.
    #[test]
    fn normalizes_hosted_zones() {
        let list = parse_xml(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<ListHostedZonesResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <HostedZones>
      <HostedZone>
         <Id>/hostedzone/Z222222VVVVVVV</Id>
         <Name>example2.com.</Name>
         <CallerReference>MyUniqueIdentifier2</CallerReference>
         <Config><Comment>This is my second hosted zone.</Comment><PrivateZone>false</PrivateZone></Config>
         <ResourceRecordSetCount>7</ResourceRecordSetCount>
      </HostedZone>
      <HostedZone>
         <Id>/hostedzone/Z2682N5HXP0BZ4</Id>
         <Name>example3.com.</Name>
         <Config><PrivateZone>true</PrivateZone></Config>
      </HostedZone>
   </HostedZones>
   <IsTruncated>false</IsTruncated>
   <MaxItems>10</MaxItems>
</ListHostedZonesResponse>"#,
        )
        .unwrap();
        let zones = repeated(list.get("HostedZones"), "HostedZone");
        let logs = parse_xml(
            r#"<ListQueryLoggingConfigsResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <QueryLoggingConfigs>
      <QueryLoggingConfig>
         <CloudWatchLogsLogGroupArn>arn:aws:logs:us-east-1:111122223333:log-group:/aws/route53/example.com:*</CloudWatchLogsLogGroupArn>
         <HostedZoneId>Z222222VVVVVVV</HostedZoneId>
         <Id>87654321-dcba-1234-abcd-1a2b3c4d5e6f</Id>
      </QueryLoggingConfig>
   </QueryLoggingConfigs>
</ListQueryLoggingConfigsResponse>"#,
        )
        .unwrap();
        let count = repeated(logs.get("QueryLoggingConfigs"), "QueryLoggingConfig").len();
        let dnssec = parse_xml(
            r#"<GetDNSSECResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
   <Status><ServeSignature>SIGNING</ServeSignature></Status>
   <KeySigningKeys><KeySigningKey><Name>ksk</Name><Status>ACTIVE</Status></KeySigningKey></KeySigningKeys>
</GetDNSSECResponse>"#,
        )
        .unwrap();
        let public = normalize_zone(zones[0], count, Some(&dnssec)).unwrap();
        assert_eq!(public["id"], json!("Z222222VVVVVVV"));
        assert_eq!(public["private_zone"], json!(false));
        assert_eq!(public["query_logging_enabled"], json!(true));
        assert_eq!(public["dnssec_signing"], json!(true));
        let private = normalize_zone(zones[1], 0, None).unwrap();
        assert_eq!(private["private_zone"], json!(true));
        assert_eq!(private["query_logging_enabled"], json!(false));
        assert_eq!(private["dnssec_signing"], Value::Null);
        assert!(normalize_zone(&json!({ "Id": "/hostedzone/Z" }), 0, None).is_none());
    }
}
