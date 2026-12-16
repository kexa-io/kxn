//! Elastic Load Balancing: Application, Network and Gateway Load Balancers
//! (`elasticloadbalancing` 2015-12-01) with their listeners and attributes,
//! the WAF web ACL of each Application Load Balancer (WAFv2), and Classic
//! Load Balancers (2012-06-01) with their listeners, attributes and TLS
//! negotiation policies.
//!
//! API references:
//! <https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/>,
//! <https://docs.aws.amazon.com/elasticloadbalancing/2012-06-01/APIReference/>.

use super::prelude::*;

const ELBV2: Service = Service {
    env_id: "ELASTIC_LOAD_BALANCING_V2",
    signing_name: "elasticloadbalancing",
    host: Host::Regional("elasticloadbalancing"),
};
const ELBV2_VERSION: &str = "2015-12-01";

const ELB: Service = Service {
    env_id: "ELASTIC_LOAD_BALANCING",
    signing_name: "elasticloadbalancing",
    host: Host::Regional("elasticloadbalancing"),
};
const ELB_VERSION: &str = "2012-06-01";

const WAFV2: Service = Service {
    env_id: "WAFV2",
    signing_name: "wafv2",
    host: Host::Regional("wafv2"),
};

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_elbv2_load_balancer", |p, _| {
        Box::pin(p.gather_elbv2_load_balancers())
    }),
    AwsObject::native("aws_elbv2_web_acl", |p, _| {
        Box::pin(p.gather_alb_web_acls())
    }),
    AwsObject::native("aws_elb_classic_load_balancer", |p, _| {
        Box::pin(p.gather_classic_load_balancers())
    }),
];

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

/// `Attributes` (`Key` / `Value` members) as a map.
fn attribute_map(attributes: Option<&Value>) -> HashMap<String, String> {
    members(attributes)
        .into_iter()
        .map(|a| (s(a, "Key").to_string(), s(a, "Value").to_string()))
        .collect()
}

/// An attribute, or the default the ELB API reference documents for it when
/// the answer leaves it out.
fn attr_bool(attrs: &HashMap<String, String>, key: &str, documented_default: bool) -> bool {
    attrs
        .get(key)
        .and_then(|v| as_bool(&Value::String(v.clone())))
        .unwrap_or(documented_default)
}

// ───────────────────────────── ALB / NLB / GWLB ─────────────────────────────

/// Whether a listener's default actions redirect to HTTPS.
fn redirects_to_https(listener: &Value) -> bool {
    members(listener.get("DefaultActions"))
        .into_iter()
        .any(|a| {
            s(a, "Type") == "redirect"
                && a.pointer("/RedirectConfig/Protocol")
                    .and_then(|v| v.as_str())
                    .is_some_and(|p| p.eq_ignore_ascii_case("HTTPS"))
        })
}

fn normalize_elbv2(lb: &Value, attributes: Option<&Value>, listeners: &[Value]) -> Value {
    let attrs = attribute_map(attributes);
    let kind = s(lb, "Type");
    let is_alb = kind == "application";

    let protocols: Vec<&str> = listeners.iter().map(|l| s(l, "Protocol")).collect();
    let tls_policies: Vec<&str> = listeners
        .iter()
        .filter(|l| matches!(s(l, "Protocol"), "HTTPS" | "TLS"))
        .map(|l| s(l, "SslPolicy"))
        .collect();
    let plain_http = listeners
        .iter()
        .filter(|l| s(l, "Protocol") == "HTTP" && !redirects_to_https(l))
        .count();

    // Defaults from the `LoadBalancerAttribute` reference: deletion
    // protection, access logs and dropping invalid headers are off, desync
    // mitigation is `defensive`.
    json!({
        "name": s(lb, "LoadBalancerName"),
        "arn": s(lb, "LoadBalancerArn"),
        "type": kind,
        "scheme": s(lb, "Scheme"),
        "internet_facing": s(lb, "Scheme") == "internet-facing",
        "az_count": members(lb.get("AvailabilityZones")).len(),
        "listener_protocols": protocols,
        "tls_policies": tls_policies,
        "http_listeners_without_https_redirect": plain_http,
        "deletion_protection": attr_bool(&attrs, "deletion_protection.enabled", false),
        "access_logs_enabled": attr_bool(&attrs, "access_logs.s3.enabled", false),
        "drop_invalid_header_fields": if is_alb {
            json!(attr_bool(&attrs, "routing.http.drop_invalid_header_fields.enabled", false))
        } else {
            Value::Null
        },
        "desync_mitigation_mode": if is_alb {
            json!(attrs.get("routing.http.desync_mitigation_mode").map(String::as_str).unwrap_or("defensive"))
        } else {
            Value::Null
        },
    })
}

// ───────────────────────────── Classic ─────────────────────────────

/// The predefined policy each `SSLNegotiationPolicyType` policy of a Classic
/// Load Balancer references (`Reference-Security-Policy`), by policy name.
fn reference_policies(policies: Option<&Value>) -> HashMap<String, String> {
    members(policies)
        .into_iter()
        .filter(|p| s(p, "PolicyTypeName") == "SSLNegotiationPolicyType")
        .map(|p| {
            let reference = members(p.get("PolicyAttributeDescriptions"))
                .into_iter()
                .find(|a| s(a, "AttributeName") == "Reference-Security-Policy")
                .map(|a| s(a, "AttributeValue").to_string())
                .unwrap_or_default();
            (s(p, "PolicyName").to_string(), reference)
        })
        .collect()
}

fn normalize_classic(lb: &Value, attributes: &Value, policies: Option<&Value>) -> Option<Value> {
    let references = reference_policies(policies);
    let listeners = members(lb.get("ListenerDescriptions"));
    let mut insecure = 0usize;
    let mut ssl_policies: Vec<String> = Vec::new();
    for l in &listeners {
        let protocol = l
            .pointer("/Listener/Protocol")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_ascii_uppercase();
        if matches!(protocol.as_str(), "HTTPS" | "SSL") {
            // A secure listener without an SSL negotiation policy has no
            // known predefined policy: it reads "" and fails the rule.
            let policy = members(l.get("PolicyNames"))
                .into_iter()
                .filter_map(|n| n.as_str())
                .find_map(|n| references.get(n).cloned())
                .unwrap_or_default();
            ssl_policies.push(policy);
        } else {
            insecure += 1;
        }
    }
    let enabled = |path: &str| attributes.pointer(path).and_then(as_bool);
    let additional = attribute_map(attributes.get("AdditionalAttributes"));
    Some(json!({
        "name": s(lb, "LoadBalancerName"),
        "scheme": s(lb, "Scheme"),
        "internet_facing": s(lb, "Scheme") == "internet-facing",
        "az_count": members(lb.get("AvailabilityZones")).len(),
        "listener_count": listeners.len(),
        "insecure_listener_count": insecure,
        "ssl_listener_policies": ssl_policies,
        "access_logs_enabled": enabled("/AccessLog/Enabled")?,
        "connection_draining_enabled": enabled("/ConnectionDraining/Enabled")?,
        "cross_zone_enabled": enabled("/CrossZoneLoadBalancing/Enabled")?,
        // Documented default: `defensive`.
        "desync_mitigation_mode": additional
            .get("elb.http.desyncmitigationmode")
            .map(String::as_str)
            .unwrap_or("defensive"),
    }))
}

// ───────────────────────────── gatherers ─────────────────────────────

impl AwsProvider {
    /// Every member of an ELB `Describe*` list, following `NextMarker`.
    async fn elb_list(
        &self,
        service: &Service,
        version: &str,
        action: &str,
        list: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        let result_key = format!("{action}Result");
        loop {
            let mut page: Vec<(&str, String)> = params.to_vec();
            if let Some(m) = &marker {
                page.push(("Marker", m.clone()));
            }
            let doc = self.query_call(service, version, action, &page).await?;
            let result = doc.get(&result_key).cloned().unwrap_or(Value::Null);
            out.extend(members(result.get(list)).into_iter().cloned());
            marker = result
                .get("NextMarker")
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .map(String::from);
            if marker.is_none() {
                return Ok(out);
            }
        }
    }

    async fn elbv2_load_balancers(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("elbv2.load_balancers", || async move {
            self.elb_list(
                &ELBV2,
                ELBV2_VERSION,
                "DescribeLoadBalancers",
                "LoadBalancers",
                &[("PageSize", "400".into())],
            )
            .await
        })
        .await
    }

    async fn gather_elbv2_load_balancers(&self) -> Result<Vec<Value>, ProviderError> {
        let lbs = self.elbv2_load_balancers().await?;
        self.fan_out(lbs.iter().cloned().collect(), |lb: Value| async move {
            let lb = &lb;
            let arn = s(lb, "LoadBalancerArn").to_string();
            let attrs = self
                .query_call(
                    &ELBV2,
                    ELBV2_VERSION,
                    "DescribeLoadBalancerAttributes",
                    &[("LoadBalancerArn", arn.clone())],
                )
                .await?;
            let listeners = self
                .elb_list(
                    &ELBV2,
                    ELBV2_VERSION,
                    "DescribeListeners",
                    "Listeners",
                    &[("LoadBalancerArn", arn)],
                )
                .await?;
            Ok(normalize_elbv2(
                lb,
                attrs.pointer("/DescribeLoadBalancerAttributesResult/Attributes"),
                &listeners,
            ))
        })
        .await
    }

    async fn gather_alb_web_acls(&self) -> Result<Vec<Value>, ProviderError> {
        let lbs = self.elbv2_load_balancers().await?;
        let albs: Vec<Value> = lbs
            .iter()
            .filter(|lb| s(lb, "Type") == "application")
            .cloned()
            .collect();
        self.fan_out(albs, |lb: Value| async move {
            let lb = &lb;
            let arn = s(lb, "LoadBalancerArn");
            let answer = self
                .json_call(
                    &WAFV2,
                    "1.1",
                    "AWSWAF_20190729.GetWebACLForResource",
                    &json!({ "ResourceArn": arn }),
                )
                .await?;
            // No association answers `{}` (or `"WebACL": null`).
            let acl = answer
                .pointer("/WebACL/ARN")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            Ok(json!({
                "name": s(lb, "LoadBalancerName"),
                "arn": arn,
                "internet_facing": s(lb, "Scheme") == "internet-facing",
                "web_acl_arn": acl,
                "protected": !acl.is_empty(),
            }))
        })
        .await
    }

    async fn gather_classic_load_balancers(&self) -> Result<Vec<Value>, ProviderError> {
        let lbs = self
            .elb_list(
                &ELB,
                ELB_VERSION,
                "DescribeLoadBalancers",
                "LoadBalancerDescriptions",
                &[("PageSize", "400".into())],
            )
            .await?;
        let rows = self
            .fan_out(lbs, |lb: Value| async move {
                let lb = &lb;
                let name = s(lb, "LoadBalancerName").to_string();
                let attrs = self
                    .query_call(
                        &ELB,
                        ELB_VERSION,
                        "DescribeLoadBalancerAttributes",
                        &[("LoadBalancerName", name.clone())],
                    )
                    .await?;
                let policies = self
                    .query_call(
                        &ELB,
                        ELB_VERSION,
                        "DescribeLoadBalancerPolicies",
                        &[("LoadBalancerName", name)],
                    )
                    .await?;
                let attributes = attrs
                    .pointer("/DescribeLoadBalancerAttributesResult/LoadBalancerAttributes")
                    .cloned()
                    .unwrap_or(Value::Null);
                Ok::<_, ProviderError>(normalize_classic(
                    lb,
                    &attributes,
                    policies.pointer("/DescribeLoadBalancerPoliciesResult/PolicyDescriptions"),
                ))
            })
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shapes from the examples of `DescribeLoadBalancers`,
    /// `DescribeLoadBalancerAttributes` and `DescribeListeners` in
    /// <https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/>.
    #[test]
    fn normalizes_an_application_load_balancer() {
        let lbs = parse_xml(
            r#"<DescribeLoadBalancersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/">
  <DescribeLoadBalancersResult>
    <LoadBalancers>
      <member>
        <LoadBalancerArn>arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/my-load-balancer/50dc6c495c0c9188</LoadBalancerArn>
        <Scheme>internet-facing</Scheme>
        <LoadBalancerName>my-load-balancer</LoadBalancerName>
        <VpcId>vpc-3ac0fb5f</VpcId>
        <Type>application</Type>
        <AvailabilityZones>
          <member><SubnetId>subnet-8360a9e7</SubnetId><ZoneName>us-west-2a</ZoneName></member>
          <member><SubnetId>subnet-b7d581c0</SubnetId><ZoneName>us-west-2b</ZoneName></member>
        </AvailabilityZones>
        <State><Code>active</Code></State>
      </member>
    </LoadBalancers>
  </DescribeLoadBalancersResult>
</DescribeLoadBalancersResponse>"#,
        )
        .unwrap();
        let lb = members(lbs.pointer("/DescribeLoadBalancersResult/LoadBalancers"))[0].clone();
        let attrs = parse_xml(
            r#"<DescribeLoadBalancerAttributesResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/">
  <DescribeLoadBalancerAttributesResult>
    <Attributes>
      <member><Value>false</Value><Key>access_logs.s3.enabled</Key></member>
      <member><Value>60</Value><Key>idle_timeout.timeout_seconds</Key></member>
      <member><Value>true</Value><Key>deletion_protection.enabled</Key></member>
      <member><Value>true</Value><Key>routing.http.drop_invalid_header_fields.enabled</Key></member>
      <member><Value>monitor</Value><Key>routing.http.desync_mitigation_mode</Key></member>
    </Attributes>
  </DescribeLoadBalancerAttributesResult>
</DescribeLoadBalancerAttributesResponse>"#,
        )
        .unwrap();
        let listeners = parse_xml(
            r#"<DescribeListenersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/">
  <DescribeListenersResult>
    <Listeners>
      <member>
        <ListenerArn>arn:aws:elasticloadbalancing:us-west-2:123456789012:listener/app/my-load-balancer/50dc6c495c0c9188/f2f7dc8efc522ab2</ListenerArn>
        <Protocol>HTTP</Protocol>
        <Port>80</Port>
        <DefaultActions><member><Type>forward</Type><TargetGroupArn>arn:tg</TargetGroupArn></member></DefaultActions>
      </member>
      <member>
        <Protocol>HTTP</Protocol><Port>8080</Port>
        <DefaultActions><member><Type>redirect</Type><RedirectConfig><Protocol>HTTPS</Protocol><Port>443</Port><StatusCode>HTTP_301</StatusCode></RedirectConfig></member></DefaultActions>
      </member>
      <member>
        <Protocol>HTTPS</Protocol><Port>443</Port><SslPolicy>ELBSecurityPolicy-2016-08</SslPolicy>
        <DefaultActions><member><Type>forward</Type></member></DefaultActions>
      </member>
    </Listeners>
  </DescribeListenersResult>
</DescribeListenersResponse>"#,
        )
        .unwrap();
        let listeners: Vec<Value> =
            members(listeners.pointer("/DescribeListenersResult/Listeners"))
                .into_iter()
                .cloned()
                .collect();
        let alb = normalize_elbv2(
            &lb,
            attrs.pointer("/DescribeLoadBalancerAttributesResult/Attributes"),
            &listeners,
        );
        assert_eq!(alb["type"], json!("application"));
        assert_eq!(alb["internet_facing"], json!(true));
        assert_eq!(alb["az_count"], json!(2));
        assert_eq!(alb["http_listeners_without_https_redirect"], json!(1));
        assert_eq!(alb["tls_policies"], json!(["ELBSecurityPolicy-2016-08"]));
        assert_eq!(alb["deletion_protection"], json!(true));
        assert_eq!(alb["access_logs_enabled"], json!(false));
        assert_eq!(alb["drop_invalid_header_fields"], json!(true));
        assert_eq!(alb["desync_mitigation_mode"], json!("monitor"));

        // A Network Load Balancer has no HTTP-only attributes.
        let nlb = normalize_elbv2(
            &json!({ "Type": "network", "Scheme": "internal" }),
            None,
            &[],
        );
        assert_eq!(nlb["drop_invalid_header_fields"], Value::Null);
        assert_eq!(nlb["deletion_protection"], json!(false));
    }

    /// Shapes from the Classic `DescribeLoadBalancers`,
    /// `DescribeLoadBalancerAttributes` and `DescribeLoadBalancerPolicies`
    /// examples of
    /// <https://docs.aws.amazon.com/elasticloadbalancing/2012-06-01/APIReference/>.
    #[test]
    fn normalizes_a_classic_load_balancer() {
        let lb = json!({
            "LoadBalancerName": "my-loadbalancer",
            "Scheme": "internet-facing",
            "AvailabilityZones": { "member": "us-west-2a" },
            "ListenerDescriptions": { "member": [
                { "Listener": { "Protocol": "HTTP", "LoadBalancerPort": "80",
                                "InstanceProtocol": "HTTP", "InstancePort": "80" },
                  "PolicyNames": "" },
                { "Listener": { "Protocol": "HTTPS", "LoadBalancerPort": "443",
                                "InstanceProtocol": "HTTP", "InstancePort": "80",
                                "SSLCertificateId": "arn:aws:iam::123456789012:server-certificate/my-server-cert" },
                  "PolicyNames": { "member": "ELBSecurityPolicy-2016-08" } }
            ]}
        });
        let attrs = parse_xml(
            r#"<DescribeLoadBalancerAttributesResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2012-06-01/">
  <DescribeLoadBalancerAttributesResult>
    <LoadBalancerAttributes>
      <ConnectionDraining><Enabled>true</Enabled><Timeout>300</Timeout></ConnectionDraining>
      <CrossZoneLoadBalancing><Enabled>false</Enabled></CrossZoneLoadBalancing>
      <AccessLog><Enabled>false</Enabled></AccessLog>
      <AdditionalAttributes><member><Key>elb.http.desyncmitigationmode</Key><Value>strictest</Value></member></AdditionalAttributes>
    </LoadBalancerAttributes>
  </DescribeLoadBalancerAttributesResult>
</DescribeLoadBalancerAttributesResponse>"#,
        )
        .unwrap();
        let policies = parse_xml(
            r#"<DescribeLoadBalancerPoliciesResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2012-06-01/">
  <DescribeLoadBalancerPoliciesResult>
    <PolicyDescriptions>
      <member>
        <PolicyName>ELBSecurityPolicy-2016-08</PolicyName>
        <PolicyTypeName>SSLNegotiationPolicyType</PolicyTypeName>
        <PolicyAttributeDescriptions>
          <member><AttributeName>Protocol-TLSv1</AttributeName><AttributeValue>true</AttributeValue></member>
          <member><AttributeName>Reference-Security-Policy</AttributeName><AttributeValue>ELBSecurityPolicy-2016-08</AttributeValue></member>
        </PolicyAttributeDescriptions>
      </member>
    </PolicyDescriptions>
  </DescribeLoadBalancerPoliciesResult>
</DescribeLoadBalancerPoliciesResponse>"#,
        )
        .unwrap();
        let attributes = attrs
            .pointer("/DescribeLoadBalancerAttributesResult/LoadBalancerAttributes")
            .unwrap();
        let clb = normalize_classic(
            &lb,
            attributes,
            policies.pointer("/DescribeLoadBalancerPoliciesResult/PolicyDescriptions"),
        )
        .unwrap();
        assert_eq!(clb["insecure_listener_count"], json!(1));
        assert_eq!(
            clb["ssl_listener_policies"],
            json!(["ELBSecurityPolicy-2016-08"])
        );
        assert_eq!(clb["connection_draining_enabled"], json!(true));
        assert_eq!(clb["cross_zone_enabled"], json!(false));
        assert_eq!(clb["access_logs_enabled"], json!(false));
        assert_eq!(clb["az_count"], json!(1));
        assert_eq!(clb["desync_mitigation_mode"], json!("strictest"));
        // Attributes missing from the answer: not a complete read.
        assert!(normalize_classic(&lb, &json!({}), None).is_none());
    }
}
