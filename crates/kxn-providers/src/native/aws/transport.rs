//! Endpoint resolution, SigV4 signing and the three AWS wire protocols.
//!
//! Every native call goes through [`AwsProvider::signed_call`], so endpoint
//! overrides, signing and error classification behave the same for every
//! service. Service modules call one of the protocol helpers:
//!
//! | Protocol | Helper | Services |
//! |---|---|---|
//! | Query (form body, XML answer) | [`AwsProvider::query_call`] | IAM, EC2, RDS, SNS, STS, ELB, Auto Scaling |
//! | `awsJson1.0` / `awsJson1.1` | [`AwsProvider::json_call`] | Cloud Control, CloudWatch, KMS, CloudTrail, ECR, Logs, Secrets Manager |
//! | REST (JSON or XML) | [`AwsProvider::rest_call`] | S3, EKS, Lambda, Access Analyzer |
//!
//! # Endpoint overrides
//!
//! As the AWS SDKs do: `AWS_ENDPOINT_URL_<SERVICE>` for one service, then
//! `AWS_ENDPOINT_URL` for all of them, and `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`
//! disables both. `<SERVICE>` is the SDK service id, uppercased, spaces
//! replaced by `_` (`IAM`, `EC2`, `S3`, `CLOUDWATCH`, `CLOUDCONTROL`,
//! `SECRETS_MANAGER`…) — the [`Service::env_id`] of each module. The provider
//! config key `endpoint_url` sits between the two (service-specific variable >
//! `endpoint_url` > `AWS_ENDPOINT_URL`).
//!
//! An override changes only where the request goes. The SigV4 credential
//! scope keeps the real signing name and region (`iam` / `us-east-1` for IAM),
//! and the signed `host` is the override's host, port included, because that
//! is the Host header actually sent. Plain `http://` is accepted only from an
//! override: the default endpoints are always `https://`.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use kxn_cloud::aws_xml::{find_first, parse_xml};
use super::AwsProvider;
use crate::aws_sigv4::{self, SigningRequest};
use crate::error::ProviderError;

/// How one AWS service is addressed and signed.
pub(super) struct Service {
    /// Suffix of `AWS_ENDPOINT_URL_<ID>`: the SDK service id, uppercased, with
    /// spaces replaced by `_` (`"IAM"`, `"EC2"`, `"CLOUDCONTROL"`).
    pub(super) env_id: &'static str,
    /// SigV4 signing name, the service part of the credential scope
    /// (`"iam"`, `"ec2"`, `"monitoring"`, `"cloudcontrolapi"`).
    pub(super) signing_name: &'static str,
    /// The default endpoint.
    pub(super) host: Host,
}

/// Default endpoint of a [`Service`].
pub(super) enum Host {
    /// `https://<prefix>.<region>.amazonaws.com`, signed for the scan region.
    Regional(&'static str),
    /// One endpoint for the whole `aws` partition (IAM), always signed for
    /// `signing_region` whatever region is scanned.
    Global {
        host: &'static str,
        signing_region: &'static str,
    },
}

/// A resolved endpoint: where to send, what to sign.
#[derive(Debug, PartialEq)]
pub(super) struct Endpoint {
    /// `scheme://host[:port]`, no path.
    origin: String,
    /// Host header value, port included when not the scheme default.
    host: String,
    /// Path prefix of an override (`""` for the defaults), no trailing `/`.
    base_path: String,
    /// Credential-scope region.
    signing_region: String,
}

impl Endpoint {
    /// Full URL and canonical path for a request to `path` (starts with `/`).
    fn target(&self, path: &str) -> (String, String) {
        let canonical = format!("{}{}", self.base_path, path);
        (format!("{}{}", self.origin, canonical), canonical)
    }
}

/// `AWS_ENDPOINT_URL` and `AWS_ENDPOINT_URL_<SERVICE>`, validated once when the
/// provider is built.
#[derive(Debug, Default, Clone)]
pub(super) struct EndpointOverrides {
    /// Keyed by the `<SERVICE>` suffix, uppercased.
    per_service: HashMap<String, url::Url>,
    config: Option<url::Url>,
    global: Option<url::Url>,
}

const ENDPOINT_ENV: &str = "AWS_ENDPOINT_URL";

impl EndpointOverrides {
    pub(super) fn from_env(config: &Value) -> Result<Self, ProviderError> {
        let config_url = config
            .as_object()
            .and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("endpoint_url"))
                    .and_then(|(_, v)| v.as_str())
            })
            .map(String::from);
        Self::from_vars(std::env::vars(), config_url)
    }

    /// Pure form of [`Self::from_env`], for tests.
    pub(super) fn from_vars(
        vars: impl IntoIterator<Item = (String, String)>,
        config_url: Option<String>,
    ) -> Result<Self, ProviderError> {
        let vars: Vec<(String, String)> = vars.into_iter().collect();
        let ignore = vars.iter().any(|(k, v)| {
            k == "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS" && v.trim().eq_ignore_ascii_case("true")
        });
        let mut out = Self::default();
        if let Some(raw) = config_url.filter(|s| !s.trim().is_empty()) {
            out.config = Some(parse_override("endpoint_url", &raw)?);
        }
        if ignore {
            return Ok(out);
        }
        for (key, value) in vars {
            if value.trim().is_empty() {
                continue;
            }
            if key == ENDPOINT_ENV {
                out.global = Some(parse_override(&key, &value)?);
            } else if let Some(service) = key.strip_prefix("AWS_ENDPOINT_URL_") {
                out.per_service
                    .insert(service.to_ascii_uppercase(), parse_override(&key, &value)?);
            }
        }
        Ok(out)
    }

    fn for_service(&self, env_id: &str) -> Option<&url::Url> {
        self.per_service
            .get(env_id)
            .or(self.config.as_ref())
            .or(self.global.as_ref())
    }

    /// Where `service` is reached from a scan of `region`.
    pub(super) fn resolve(&self, service: &Service, region: &str) -> Endpoint {
        let signing_region = match service.host {
            Host::Regional(_) => region.to_string(),
            Host::Global { signing_region, .. } => signing_region.to_string(),
        };
        if let Some(url) = self.for_service(service.env_id) {
            let host = match url.port() {
                Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
                None => url.host_str().unwrap_or_default().to_string(),
            };
            return Endpoint {
                origin: format!("{}://{host}", url.scheme()),
                host,
                base_path: url.path().trim_end_matches('/').to_string(),
                signing_region,
            };
        }
        let host = match service.host {
            Host::Regional(prefix) => format!("{prefix}.{region}.amazonaws.com"),
            Host::Global { host, .. } => host.to_string(),
        };
        Endpoint {
            origin: format!("https://{host}"),
            host,
            base_path: String::new(),
            signing_region,
        }
    }
}

/// An override must be a plain `http(s)://host[:port][/path]` URL. Anything
/// else is refused up front rather than producing requests to a surprising
/// place.
fn parse_override(source: &str, raw: &str) -> Result<url::Url, ProviderError> {
    let bad = |why: &str| ProviderError::InvalidConfig(format!("{source}={raw}: {why}"));
    let url = url::Url::parse(raw.trim()).map_err(|e| bad(&e.to_string()))?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(bad("the scheme must be http or https"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(bad("no host"));
    }
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Err(bad(
            "an endpoint URL carries no query, fragment or credentials",
        ));
    }
    Ok(url)
}

// ───────────────────────── signed calls ─────────────────────────

impl AwsProvider {
    /// Where `service` is reached for this scan.
    pub(super) fn endpoint(&self, service: &Service) -> Endpoint {
        self.endpoints.resolve(service, &self.region)
    }

    /// One signed request; returns the body of a 2xx answer, or the AWS error
    /// mapped onto [`ProviderError`] (`NoSuchEntity` → `NotFound`,
    /// `AccessDenied` → `Auth`, throttling → `RateLimited`…).
    ///
    /// `path` starts with `/` and is already percent-encoded (see
    /// [`aws_sigv4::encode_uri_path`]); `query` is unencoded. `what` names the
    /// call in errors and logs.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn signed_call(
        &self,
        service: &Service,
        method: &str,
        path: &str,
        query: &[(String, String)],
        headers: BTreeMap<String, String>,
        payload: Vec<u8>,
        what: &str,
    ) -> Result<String, ProviderError> {
        let endpoint = self.endpoint(service);
        let (mut url, canonical_uri) = endpoint.target(path);
        if !query.is_empty() {
            let encoded: Vec<String> = query
                .iter()
                .map(|(k, v)| format!("{}={}", aws_sigv4::uri_encode(k), aws_sigv4::uri_encode(v)))
                .collect();
            url = format!("{url}?{}", encoded.join("&"));
        }
        let payload_sha256 = aws_sigv4::sha256_hex(&payload);
        let signed = aws_sigv4::sign(
            &self.credentials()?,
            &SigningRequest {
                region: &endpoint.signing_region,
                service: service.signing_name,
                method,
                host: &endpoint.host,
                canonical_uri: &canonical_uri,
                query,
                headers: &headers,
                payload_sha256: &payload_sha256,
            },
        );
        send_signed(method, &url, signed, payload, what).await
    }

    /// One Query-protocol call (`Action=…&Version=…` form body). The XML answer
    /// is returned as [`parse_xml`] reads it: the root element's content, so
    /// `/GetAccountSummaryResult/SummaryMap` addresses the result.
    pub(super) async fn query_call(
        &self,
        service: &Service,
        api_version: &str,
        action: &str,
        params: &[(&str, String)],
    ) -> Result<Value, ProviderError> {
        let mut form: Vec<(String, String)> = vec![
            ("Action".to_string(), action.to_string()),
            ("Version".to_string(), api_version.to_string()),
        ];
        form.extend(params.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let body = form
            .iter()
            .map(|(k, v)| format!("{}={}", aws_sigv4::uri_encode(k), aws_sigv4::uri_encode(v)))
            .collect::<Vec<_>>()
            .join("&");

        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_string(),
            "application/x-www-form-urlencoded; charset=utf-8".to_string(),
        );
        // The parameters travel in the body, so the canonical query string is
        // empty and the body is what gets hashed.
        let text = self
            .signed_call(
                service,
                "POST",
                "/",
                &[],
                headers,
                body.into_bytes(),
                action,
            )
            .await?;
        parse_xml(&text).ok_or_else(|| {
            ProviderError::Api(format!(
                "{} {action}: unparseable XML response",
                service.env_id
            ))
        })
    }

    /// One `awsJson1.0` / `awsJson1.1` call: `x-amz-target: <target>`, JSON in,
    /// JSON out. `json_version` is `"1.0"` or `"1.1"`, as the service's API
    /// reference states; `target` is `<TargetPrefix>.<Operation>`.
    pub(super) async fn json_call(
        &self,
        service: &Service,
        json_version: &str,
        target: &str,
        body: &Value,
    ) -> Result<Value, ProviderError> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| ProviderError::Api(format!("cannot encode {target}: {e}")))?;
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_string(),
            format!("application/x-amz-json-{json_version}"),
        );
        headers.insert("x-amz-target".to_string(), target.to_string());
        let text = self
            .signed_call(service, "POST", "/", &[], headers, payload, target)
            .await?;
        serde_json::from_str(&text)
            .map_err(|e| ProviderError::Api(format!("{target}: invalid JSON response: {e}")))
    }

    /// One REST call without a body (`GET /2015-03-31/functions`); returns the
    /// raw text for the caller to read as JSON or with [`parse_xml`].
    // No service module speaks REST yet; S3, EKS and Lambda gatherers will.
    #[allow(dead_code)]
    pub(super) async fn rest_call(
        &self,
        service: &Service,
        method: &str,
        path: &str,
        query: &[(String, String)],
    ) -> Result<String, ProviderError> {
        let what = format!("{} {method} {path}", service.env_id);
        // S3 refuses a request without `x-amz-content-sha256`; the other REST
        // services accept it.
        let mut headers = BTreeMap::new();
        headers.insert(
            "x-amz-content-sha256".to_string(),
            aws_sigv4::EMPTY_PAYLOAD_SHA256.to_string(),
        );
        self.signed_call(service, method, path, query, headers, Vec::new(), &what)
            .await
    }
}

/// Send a request whose headers were produced by the signer, verbatim.
///
/// Every header the signer returned is set and nothing else is: an extra or
/// altered header is exactly what makes a correct signature look wrong.
async fn send_signed(
    method: &str,
    url: &str,
    signed: BTreeMap<String, String>,
    payload: Vec<u8>,
    what: &str,
) -> Result<String, ProviderError> {
    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| ProviderError::InvalidConfig(format!("{what}: bad HTTP method {method}")))?;
    let mut request = crate::http::shared_client().request(method, url);
    for (name, value) in &signed {
        // reqwest derives Host from the URL, and setting it by hand on top can
        // duplicate it; the signed value and the URL host are the same string
        // because both come from the same resolved endpoint.
        if name == "host" {
            continue;
        }
        request = request.header(name.as_str(), value.as_str());
    }

    let response = request
        .body(payload)
        .send()
        .await
        .map_err(|e| ProviderError::Connection(format!("{what}: {e}")))?;

    let status = response.status();
    // REST-JSON services (Lambda, API Gateway, EKS) name the error in this
    // header rather than in the body.
    let header_code = response
        .headers()
        .get("x-amzn-errortype")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(':').next().unwrap_or(v).to_string());
    let text = response
        .text()
        .await
        .map_err(|e| ProviderError::Api(format!("{what}: cannot read response body: {e}")))?;

    if status.is_success() {
        return Ok(text);
    }
    Err(classify_error_with(
        status,
        header_code.as_deref(),
        &text,
        what,
    ))
}

/// Map an AWS error response onto the provider's error taxonomy so callers can
/// tell "you may not read this" from "this does not exist" from "slow down".
#[cfg(test)]
fn classify_error(status: reqwest::StatusCode, body: &str, what: &str) -> ProviderError {
    classify_error_with(status, None, body, what)
}

/// The same, given the `x-amzn-errortype` header, which wins over the body
/// when present.
fn classify_error_with(
    status: reqwest::StatusCode,
    header_code: Option<&str>,
    body: &str,
    what: &str,
) -> ProviderError {
    let code = match header_code.filter(|c| !c.is_empty()) {
        Some(c) => c.to_string(),
        None => error_code(body),
    };
    let message = format!("{what} ({status}) {code}: {}", body.trim());
    match code.as_str() {
        "NoSuchEntity"
        | "ResourceNotFoundException"
        | "TypeNotFoundException"
        | "NotFoundException" => ProviderError::NotFound(message),
        "AccessDenied"
        | "AccessDeniedException"
        | "UnauthorizedOperation"
        | "InvalidClientTokenId"
        | "SignatureDoesNotMatch"
        | "ExpiredToken"
        | "ExpiredTokenException" => ProviderError::Auth(message),
        "Throttling"
        | "ThrottlingException"
        | "TooManyRequestsException"
        | "RequestLimitExceeded" => ProviderError::RateLimited {
            retry_after_secs: 5,
        },
        _ if status == reqwest::StatusCode::TOO_MANY_REQUESTS => ProviderError::RateLimited {
            retry_after_secs: 5,
        },
        _ if status == reqwest::StatusCode::FORBIDDEN
            || status == reqwest::StatusCode::UNAUTHORIZED =>
        {
            ProviderError::Auth(message)
        }
        _ => ProviderError::Api(message),
    }
}

/// Pull the error code out of either AWS error dialect: the JSON one used by
/// Cloud Control (`__type` / `code`) and the XML one used by IAM (`<Code>`).
fn error_code(body: &str) -> String {
    if let Ok(json) = serde_json::from_str::<Value>(body) {
        for key in ["__type", "code", "Code"] {
            if let Some(raw) = json.get(key).and_then(|v| v.as_str()) {
                // `__type` is often `com.amazonaws...#AccessDeniedException`.
                return raw.rsplit(['#', ':']).next().unwrap_or(raw).to_string();
            }
        }
    }
    if let Some(doc) = parse_xml(body) {
        if let Some(code) = find_first(&doc, "Code").and_then(|v| v.as_str()) {
            return code.to_string();
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_error_code_from_both_aws_dialects() {
        assert_eq!(
            error_code(r#"{"__type":"com.amazon.coral.service#AccessDeniedException"}"#),
            "AccessDeniedException"
        );
        let iam_error = r#"<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <Error><Type>Sender</Type><Code>NoSuchEntity</Code>
  <Message>The Password Policy with domain name 123456789012 cannot be found.</Message></Error>
  <RequestId>c7e9f0b1</RequestId>
</ErrorResponse>"#;
        assert_eq!(error_code(iam_error), "NoSuchEntity");
        // A missing password policy must surface as NotFound so the collector
        // can tell "no policy" from "the call failed".
        assert!(matches!(
            classify_error(
                reqwest::StatusCode::NOT_FOUND,
                iam_error,
                "GetAccountPasswordPolicy"
            ),
            ProviderError::NotFound(_)
        ));
        assert!(matches!(
            classify_error(
                reqwest::StatusCode::FORBIDDEN,
                r#"{"__type":"SignatureDoesNotMatch"}"#,
                "ListResources"
            ),
            ProviderError::Auth(_)
        ));
    }

    /// Lambda and API Gateway put the error code in `x-amzn-ErrorType` and
    /// answer a body without `__type`; a missing function policy must still
    /// read as NotFound.
    #[test]
    fn the_error_type_header_wins_over_the_body() {
        let e = classify_error_with(
            reqwest::StatusCode::NOT_FOUND,
            Some("ResourceNotFoundException"),
            r#"{"Type":"User","Message":"The resource you requested does not exist."}"#,
            "GetPolicy",
        );
        assert!(matches!(e, ProviderError::NotFound(_)));
        let e = classify_error_with(
            reqwest::StatusCode::NOT_FOUND,
            Some("NotFoundException"),
            r#"{"message":"Invalid stage identifier specified"}"#,
            "GetStage",
        );
        assert!(matches!(e, ProviderError::NotFound(_)));
    }

    fn overrides(vars: &[(&str, &str)], config: Option<&str>) -> EndpointOverrides {
        EndpointOverrides::from_vars(
            vars.iter().map(|(k, v)| (k.to_string(), v.to_string())),
            config.map(String::from),
        )
        .unwrap()
    }

    const IAM: Service = Service {
        env_id: "IAM",
        signing_name: "iam",
        host: Host::Global {
            host: "iam.amazonaws.com",
            signing_region: "us-east-1",
        },
    };
    const EC2: Service = Service {
        env_id: "EC2",
        signing_name: "ec2",
        host: Host::Regional("ec2"),
    };

    #[test]
    fn default_endpoints_are_https_and_keep_the_signing_region() {
        let none = overrides(&[], None);
        let iam = none.resolve(&IAM, "eu-west-3");
        assert_eq!(iam.target("/").0, "https://iam.amazonaws.com/");
        assert_eq!(iam.signing_region, "us-east-1");
        let ec2 = none.resolve(&EC2, "eu-west-3");
        assert_eq!(ec2.target("/").0, "https://ec2.eu-west-3.amazonaws.com/");
        assert_eq!(ec2.host, "ec2.eu-west-3.amazonaws.com");
        assert_eq!(ec2.signing_region, "eu-west-3");
    }

    #[test]
    fn a_global_override_redirects_every_service_but_not_the_scope() {
        let o = overrides(&[("AWS_ENDPOINT_URL", "http://moto:5000")], None);
        let iam = o.resolve(&IAM, "eu-west-3");
        assert_eq!(iam.target("/"), ("http://moto:5000/".into(), "/".into()));
        assert_eq!(iam.host, "moto:5000");
        assert_eq!(
            iam.signing_region, "us-east-1",
            "IAM stays signed for us-east-1"
        );
        let ec2 = o.resolve(&EC2, "eu-west-3");
        assert_eq!(ec2.host, "moto:5000");
        assert_eq!(ec2.signing_region, "eu-west-3");
    }

    #[test]
    fn a_service_override_beats_config_which_beats_the_global_one() {
        let o = overrides(
            &[
                ("AWS_ENDPOINT_URL", "http://global:1"),
                ("AWS_ENDPOINT_URL_IAM", "https://iam.local:8443/"),
            ],
            Some("http://config:2"),
        );
        assert_eq!(o.resolve(&IAM, "us-east-1").host, "iam.local:8443");
        assert_eq!(o.resolve(&EC2, "us-east-1").host, "config:2");
        let o = overrides(&[("AWS_ENDPOINT_URL", "http://global:1")], None);
        assert_eq!(o.resolve(&EC2, "us-east-1").host, "global:1");
    }

    #[test]
    fn an_override_path_prefixes_the_request_path() {
        let o = overrides(
            &[("AWS_ENDPOINT_URL_EC2", "https://proxy.example/aws/ec2/")],
            None,
        );
        let (url, canonical) = o.resolve(&EC2, "us-east-1").target("/");
        assert_eq!(url, "https://proxy.example/aws/ec2/");
        assert_eq!(canonical, "/aws/ec2/");
        // A default port is not part of the Host header.
        let o = overrides(&[("AWS_ENDPOINT_URL", "https://proxy.example:443")], None);
        assert_eq!(o.resolve(&EC2, "us-east-1").host, "proxy.example");
    }

    #[test]
    fn overrides_can_be_switched_off_like_the_sdks() {
        let o = overrides(
            &[
                ("AWS_ENDPOINT_URL", "http://moto:5000"),
                ("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true"),
            ],
            None,
        );
        assert_eq!(
            o.resolve(&IAM, "us-east-1").target("/").0,
            "https://iam.amazonaws.com/"
        );
    }

    #[test]
    fn malformed_overrides_are_refused() {
        for bad in [
            "ftp://moto:21",
            "moto:5000",
            "http://",
            "http://moto/?a=1",
            "http://u:p@moto/",
        ] {
            let err = EndpointOverrides::from_vars(
                [("AWS_ENDPOINT_URL".to_string(), bad.to_string())],
                None,
            )
            .err();
            assert!(
                matches!(err, Some(ProviderError::InvalidConfig(_))),
                "{bad} should be refused"
            );
        }
    }
}
