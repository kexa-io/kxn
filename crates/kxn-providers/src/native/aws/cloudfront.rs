//! CloudFront distributions (REST-XML API 2020-05-31, global endpoint).
//!
//! `ListDistributions` gives the distribution summaries; logging and the
//! default root object are only in `GetDistributionConfig`, which is read
//! for each distribution and is the only source used for the rules.
//!
//! API reference: <https://docs.aws.amazon.com/cloudfront/latest/APIReference/>.

use super::prelude::*;

const CLOUDFRONT: Service = Service {
    env_id: "CLOUDFRONT",
    signing_name: "cloudfront",
    host: Host::Global {
        host: "cloudfront.amazonaws.com",
        signing_region: "us-east-1",
    },
};
const API: &str = "/2020-05-31";

pub(super) const OBJECTS: &[AwsObject] =
    &[AwsObject::native("aws_cloudfront_distribution", |p, _| {
        Box::pin(p.gather_cloudfront_distributions())
    })];

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

/// `<Xs><Quantity>n</Quantity><Items><X/>…</Items></Xs>`.
fn items<'a>(list: Option<&'a Value>, tag: &str) -> Vec<&'a Value> {
    repeated(list.and_then(|l| l.get("Items")), tag)
}

/// Protocols CloudFront can still offer an origin that are deprecated.
const DEPRECATED_ORIGIN_PROTOCOLS: &[&str] = &["SSLv3", "TLSv1", "TLSv1.1"];

/// An S3 REST origin: `S3OriginConfig`, or — when a reply leaves that empty
/// block out — a bucket endpoint without `CustomOriginConfig`. (A bucket
/// *website* endpoint is a custom origin and cannot use OAC.)
fn is_s3_origin(o: &Value) -> bool {
    if o.get("S3OriginConfig").is_some() {
        return true;
    }
    let domain = s(o, "DomainName");
    o.get("CustomOriginConfig").is_none()
        && domain.ends_with(".amazonaws.com")
        && (domain.contains(".s3.") || domain.contains(".s3-"))
}

/// One `DistributionConfig`. `None` when the body misses the parts the rules
/// read (viewer certificate, default cache behaviour).
fn normalize_distribution(id: &str, domain: &str, cfg: &Value) -> Option<Value> {
    let default_behavior = cfg.get("DefaultCacheBehavior")?;
    let viewer_cert = cfg.get("ViewerCertificate")?;

    let mut behaviors = vec![default_behavior];
    behaviors.extend(items(cfg.get("CacheBehaviors"), "CacheBehavior"));
    let viewer_https_only = behaviors.iter().all(|b| {
        matches!(
            s(b, "ViewerProtocolPolicy"),
            "https-only" | "redirect-to-https"
        )
    });

    let origins = items(cfg.get("Origins"), "Origin");
    let mut s3_without_oac: Vec<&str> = Vec::new();
    let mut custom_http: Vec<&str> = Vec::new();
    let mut custom_deprecated: Vec<&str> = Vec::new();
    for o in &origins {
        let origin_id = s(o, "Id");
        if is_s3_origin(o) {
            if s(o, "OriginAccessControlId").is_empty() {
                s3_without_oac.push(origin_id);
            }
        } else if let Some(custom) = o.get("CustomOriginConfig") {
            match s(custom, "OriginProtocolPolicy") {
                "http-only" => custom_http.push(origin_id),
                // match-viewer forwards plain HTTP whenever a viewer may use it.
                "match-viewer" if !viewer_https_only => custom_http.push(origin_id),
                _ => {}
            }
            let protocols = items(custom.get("OriginSslProtocols"), "SslProtocol");
            if protocols.iter().any(|p| {
                p.as_str()
                    .is_some_and(|p| DEPRECATED_ORIGIN_PROTOCOLS.contains(&p))
            }) {
                custom_deprecated.push(origin_id);
            }
        }
    }

    // A distribution with an ACM or IAM certificate serves that certificate,
    // whatever `CloudFrontDefaultCertificate` says next to it.
    let custom_cert = !s(viewer_cert, "ACMCertificateArn").is_empty()
        || !s(viewer_cert, "IAMCertificateId").is_empty();
    let default_cert = !custom_cert
        && viewer_cert
            .get("CloudFrontDefaultCertificate")
            .and_then(as_bool)
            .unwrap_or(false);
    let web_acl = s(cfg, "WebACLId");
    Some(json!({
        "id": id,
        "domain_name": domain,
        "enabled": cfg.get("Enabled").and_then(as_bool).unwrap_or(false),
        "viewer_https_only": viewer_https_only,
        "uses_default_certificate": default_cert,
        "minimum_protocol_version": s(viewer_cert, "MinimumProtocolVersion"),
        "ssl_support_method": s(viewer_cert, "SSLSupportMethod"),
        "web_acl_id": web_acl,
        "waf_enabled": !web_acl.is_empty(),
        // Standard logging (legacy) as `DistributionConfig` reports it;
        // logging v2 through CloudWatch deliveries is not visible here.
        "logging_enabled": cfg.pointer("/Logging/Enabled").and_then(as_bool).unwrap_or(false),
        "default_root_object": s(cfg, "DefaultRootObject"),
        "origin_count": origins.len(),
        "origin_group_count": cfg.pointer("/OriginGroups/Quantity").and_then(as_u64).unwrap_or(0),
        "s3_origins_without_oac": s3_without_oac,
        "custom_origins_over_http": custom_http,
        "custom_origins_with_deprecated_tls": custom_deprecated,
    }))
}

impl AwsProvider {
    async fn cloudfront_get(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Value, ProviderError> {
        let text = self.rest_call(&CLOUDFRONT, "GET", path, query).await?;
        parse_xml(&text)
            .ok_or_else(|| ProviderError::Api(format!("CloudFront GET {path}: unparseable XML")))
    }

    async fn gather_cloudfront_distributions(&self) -> Result<Vec<Value>, ProviderError> {
        let mut summaries: Vec<Value> = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut query = vec![("MaxItems".to_string(), "100".to_string())];
            if let Some(m) = &marker {
                query.push(("Marker".to_string(), m.clone()));
            }
            let page = self
                .cloudfront_get(&format!("{API}/distribution"), &query)
                .await?;
            summaries.extend(
                repeated(page.get("Items"), "DistributionSummary")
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
            .fan_out(summaries, |summary| async move {
                let id = s(&summary, "Id").to_string();
                let cfg = self
                    .cloudfront_get(&format!("{API}/distribution/{id}/config"), &[])
                    .await?;
                let row = normalize_distribution(&id, s(&summary, "DomainName"), &cfg);
                if row.is_none() {
                    tracing::warn!(distribution = %id, "AWS: incomplete CloudFront DistributionConfig; not scored");
                }
                Ok::<_, ProviderError>(row)
            })
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `GetDistributionConfig` body shaped as in
    /// <https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_GetDistributionConfig.html>
    /// (elements of `DistributionConfig`).
    const CONFIG: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<DistributionConfig xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/">
  <CallerReference>example-2024</CallerReference>
  <DefaultRootObject></DefaultRootObject>
  <Origins>
    <Quantity>2</Quantity>
    <Items>
      <Origin>
        <Id>assets</Id>
        <DomainName>assets.s3.us-east-1.amazonaws.com</DomainName>
        <OriginPath></OriginPath>
        <S3OriginConfig><OriginAccessIdentity>origin-access-identity/cloudfront/E1</OriginAccessIdentity></S3OriginConfig>
        <OriginAccessControlId></OriginAccessControlId>
      </Origin>
      <Origin>
        <Id>api</Id>
        <DomainName>api.example.com</DomainName>
        <CustomOriginConfig>
          <HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort>
          <OriginProtocolPolicy>match-viewer</OriginProtocolPolicy>
          <OriginSslProtocols><Quantity>2</Quantity><Items><SslProtocol>TLSv1</SslProtocol><SslProtocol>TLSv1.2</SslProtocol></Items></OriginSslProtocols>
        </CustomOriginConfig>
      </Origin>
    </Items>
  </Origins>
  <OriginGroups><Quantity>0</Quantity></OriginGroups>
  <DefaultCacheBehavior>
    <TargetOriginId>assets</TargetOriginId>
    <ViewerProtocolPolicy>redirect-to-https</ViewerProtocolPolicy>
  </DefaultCacheBehavior>
  <CacheBehaviors>
    <Quantity>1</Quantity>
    <Items><CacheBehavior><PathPattern>/api/*</PathPattern><TargetOriginId>api</TargetOriginId><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy></CacheBehavior></Items>
  </CacheBehaviors>
  <Comment></Comment>
  <Logging><Enabled>false</Enabled><IncludeCookies>false</IncludeCookies><Bucket></Bucket><Prefix></Prefix></Logging>
  <PriceClass>PriceClass_All</PriceClass>
  <Enabled>true</Enabled>
  <ViewerCertificate>
    <CloudFrontDefaultCertificate>true</CloudFrontDefaultCertificate>
    <MinimumProtocolVersion>TLSv1</MinimumProtocolVersion>
    <CertificateSource>cloudfront</CertificateSource>
  </ViewerCertificate>
  <WebACLId></WebACLId>
  <HttpVersion>http2</HttpVersion>
</DistributionConfig>"#;

    #[test]
    fn normalizes_a_distribution_config() {
        let cfg = parse_xml(CONFIG).unwrap();
        let d = normalize_distribution("EDFDVBD6EXAMPLE", "d111111abcdef8.cloudfront.net", &cfg)
            .unwrap();
        assert_eq!(d["viewer_https_only"], json!(false));
        assert_eq!(d["uses_default_certificate"], json!(true));
        assert_eq!(d["waf_enabled"], json!(false));
        assert_eq!(d["logging_enabled"], json!(false));
        assert_eq!(d["default_root_object"], json!(""));
        assert_eq!(d["origin_count"], json!(2));
        // An origin access identity is the legacy mechanism, not OAC.
        assert_eq!(d["s3_origins_without_oac"], json!(["assets"]));
        assert_eq!(d["custom_origins_over_http"], json!(["api"]));
        assert_eq!(d["custom_origins_with_deprecated_tls"], json!(["api"]));
    }

    #[test]
    fn a_hardened_distribution_passes_everything() {
        let cfg = parse_xml(
            r#"<DistributionConfig>
  <DefaultRootObject>index.html</DefaultRootObject>
  <Origins><Quantity>1</Quantity><Items><Origin><Id>s3</Id><DomainName>b.s3.amazonaws.com</DomainName>
    <S3OriginConfig><OriginAccessIdentity></OriginAccessIdentity></S3OriginConfig>
    <OriginAccessControlId>E2QWRUHAPOMQZL</OriginAccessControlId></Origin></Items></Origins>
  <DefaultCacheBehavior><ViewerProtocolPolicy>https-only</ViewerProtocolPolicy></DefaultCacheBehavior>
  <CacheBehaviors><Quantity>0</Quantity></CacheBehaviors>
  <Logging><Enabled>true</Enabled><Bucket>logs.s3.amazonaws.com</Bucket></Logging>
  <Enabled>true</Enabled>
  <ViewerCertificate><ACMCertificateArn>arn:aws:acm:us-east-1:123456789012:certificate/abc</ACMCertificateArn>
    <SSLSupportMethod>sni-only</SSLSupportMethod><MinimumProtocolVersion>TLSv1.2_2021</MinimumProtocolVersion>
    <CloudFrontDefaultCertificate>false</CloudFrontDefaultCertificate></ViewerCertificate>
  <WebACLId>arn:aws:wafv2:us-east-1:123456789012:global/webacl/a/b</WebACLId>
</DistributionConfig>"#,
        )
        .unwrap();
        let d = normalize_distribution("E1", "x.cloudfront.net", &cfg).unwrap();
        assert_eq!(d["viewer_https_only"], json!(true));
        assert_eq!(d["uses_default_certificate"], json!(false));
        assert_eq!(d["minimum_protocol_version"], json!("TLSv1.2_2021"));
        assert_eq!(d["ssl_support_method"], json!("sni-only"));
        assert_eq!(d["waf_enabled"], json!(true));
        assert_eq!(d["logging_enabled"], json!(true));
        assert_eq!(d["s3_origins_without_oac"], json!([]));
        assert!(normalize_distribution("E2", "", &json!({ "Enabled": "true" })).is_none());
        assert!(is_s3_origin(
            &json!({ "Id": "b", "DomainName": "b.s3.us-east-1.amazonaws.com" })
        ));
        assert!(!is_s3_origin(
            &json!({ "Id": "w", "DomainName": "b.s3-website-us-east-1.amazonaws.com",
                                       "CustomOriginConfig": { "OriginProtocolPolicy": "http-only" } })
        ));
    }
}
