//! AWS Query-protocol calls (EC2, RDS, CloudWatch…) for programs that need a
//! few of them rather than the full collector of `kxn-providers`.
//!
//! [`Session::sign_in`] finds credentials and a region the way the AWS tools
//! do, [`Session::query`] sends one signed call.

use std::collections::{BTreeMap, HashMap};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::aws_sigv4::{self, Credentials, SigningRequest};
use crate::aws_xml::{find_first, parse_xml};

/// One service of the Query protocol.
pub struct Service {
    /// Host prefix and signing name, the same for every service below.
    pub name: &'static str,
    pub version: &'static str,
}

pub const EC2: Service = Service { name: "ec2", version: "2016-11-15" };
pub const RDS: Service = Service { name: "rds", version: "2014-10-31" };
pub const CLOUDWATCH: Service = Service { name: "monitoring", version: "2010-08-01" };

/// Who asks, and the region used when none is given.
#[derive(Clone)]
pub struct Session {
    credentials: Credentials,
    pub region: Option<String>,
}

impl Session {
    /// Credentials, first match: the environment (when no profile is asked
    /// for), the keys written in `~/.aws/credentials`, then the AWS CLI, which
    /// alone knows SSO and assumed roles.
    pub fn sign_in(profile: Option<&str>) -> Result<Self> {
        let named = profile.map(String::from).or_else(|| env("AWS_PROFILE"));
        let name = named.as_deref().unwrap_or("default");
        let config = section(&aws_file("AWS_CONFIG_FILE", "config"), &config_section(name));
        let region = match profile {
            None => env("AWS_REGION").or_else(|| env("AWS_DEFAULT_REGION")),
            Some(_) => None,
        }
        .or_else(|| config.get("region").cloned());

        let from_env = if profile.is_none() { Credentials::from_env().ok() } else { None };
        let credentials = match from_env {
            Some(c) => c,
            None => match file_keys(&aws_file("AWS_SHARED_CREDENTIALS_FILE", "credentials"), name) {
                Some(c) => c,
                None => Credentials::from_aws_cli(named.as_deref())?.0,
            },
        };
        Ok(Self { credentials, region })
    }

    /// One read. Returns the answer as [`parse_xml`] reads it.
    pub async fn query(&self, service: &Service, region: &str, action: &str, params: &[(&str, &str)]) -> Result<Value> {
        // The region becomes part of the host the signed request goes to.
        if region.is_empty() || !region.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            bail!("invalid AWS region {region:?}");
        }
        // `AWS_ENDPOINT_URL`, as in the AWS tools: LocalStack, a private endpoint.
        let origin = env("AWS_ENDPOINT_URL")
            .map(|u| u.trim_end_matches('/').to_string())
            .unwrap_or_else(|| format!("https://{}.{region}.amazonaws.com", service.name));
        let host = aws_sigv4::host_from_url(&origin)?;
        let body = [("Action", action), ("Version", service.version)]
            .iter()
            .chain(params)
            .map(|(k, v)| format!("{}={}", aws_sigv4::uri_encode(k), aws_sigv4::uri_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        let headers = BTreeMap::from([(
            "content-type".to_string(),
            "application/x-www-form-urlencoded; charset=utf-8".to_string(),
        )]);
        let mut attempt = 0;
        loop {
            let signed = aws_sigv4::sign(
                &self.credentials,
                &SigningRequest {
                    region,
                    service: service.name,
                    method: "POST",
                    host: &host,
                    canonical_uri: "/",
                    query: &[],
                    headers: &headers,
                    payload_sha256: &aws_sigv4::sha256_hex(body.as_bytes()),
                },
            );
            let mut request = crate::http::shared_client().post(format!("{origin}/"));
            for (name, value) in signed.iter().filter(|(n, _)| *n != "host") {
                request = request.header(name, value);
            }
            let answer = request.body(body.clone()).send().await.with_context(|| format!("{action} in {region}"))?;
            let status = answer.status();
            let text = answer.text().await.with_context(|| format!("{action} in {region}"))?;
            let doc = parse_xml(&text);
            if status.is_success() {
                return doc.with_context(|| format!("{action} in {region}: unreadable answer"));
            }
            let field = |name: &str| {
                doc.as_ref().and_then(|d| find_first(d, name)).and_then(Value::as_str).unwrap_or_default().to_string()
            };
            let code = field("Code");
            if attempt < 4 && matches!(code.as_str(), "Throttling" | "RequestLimitExceeded") {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_secs(1 << attempt)).await;
                continue;
            }
            bail!("{action} in {region}: {status} {code} {}", field("Message"));
        }
    }

    /// Every page of a list; `token` is the name the service gives to its
    /// page marker (`NextToken`/`nextToken` for EC2, `Marker` for RDS).
    pub async fn query_all(&self, service: &Service, region: &str, action: &str, token: (&str, &str)) -> Result<Vec<Value>> {
        let mut pages = vec![];
        let mut next: Option<String> = None;
        loop {
            let params: Vec<(&str, &str)> = next.iter().map(|n| (token.0, n.as_str())).collect();
            let page = self.query(service, region, action, &params).await?;
            let after = find_first(&page, token.1).and_then(Value::as_str).filter(|t| !t.is_empty()).map(String::from);
            pages.push(page);
            // The same marker twice would never end.
            if after.is_none() || after == next {
                return Ok(pages);
            }
            next = after;
        }
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn aws_file(variable: &str, name: &str) -> String {
    let path = env(variable).map(Into::into).or_else(|| dirs::home_dir().map(|h| h.join(".aws").join(name)));
    path.and_then(|p| std::fs::read_to_string(p).ok()).unwrap_or_default()
}

fn config_section(profile: &str) -> String {
    if profile == "default" { profile.into() } else { format!("profile {profile}") }
}

/// The settings of one `[section]` of an AWS configuration file.
fn section(text: &str, name: &str) -> HashMap<String, String> {
    let mut inside = false;
    let mut out = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(title) = trimmed.strip_prefix('[').and_then(|t| t.split(']').next()) {
            inside = title.split_whitespace().eq(name.split_whitespace());
        } else if inside && !trimmed.starts_with(['#', ';']) && !line.starts_with([' ', '\t']) {
            if let Some((k, v)) = trimmed.split_once('=') {
                out.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
    }
    out
}

fn file_keys(text: &str, profile: &str) -> Option<Credentials> {
    let mut s = section(text, profile);
    let mut take = |k: &str| s.remove(k).filter(|v| !v.is_empty());
    Some(Credentials::new(take("aws_access_key_id")?, take("aws_secret_access_key")?, take("aws_session_token")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "[default]\naws_access_key_id = A1\naws_secret_access_key = s=1/+\n\n[work]\n# old\naws_access_key_id=B2\naws_secret_access_key=s2\naws_session_token = t2\n[sso]\nregion = eu-west-3\n";

    #[test]
    fn keys_of_a_profile() {
        let d = file_keys(FILE, "default").unwrap();
        assert_eq!((d.access_key.as_str(), d.secret_key.as_str(), d.session_token), ("A1", "s=1/+", None));
        let w = file_keys(FILE, "work").unwrap();
        assert_eq!((w.access_key.as_str(), w.session_token.as_deref()), ("B2", Some("t2")));
        // No key pair in the file: the AWS CLI has to be asked.
        assert!(file_keys(FILE, "sso").is_none());
        assert!(file_keys(FILE, "absent").is_none());
    }

    #[test]
    fn region_of_a_profile() {
        let text = "[default]\nregion = us-east-1\n[profile work]\nregion = eu-west-3\ns3 =\n  region = nested\n";
        assert_eq!(section(text, &config_section("default"))["region"], "us-east-1");
        assert_eq!(section(text, &config_section("work"))["region"], "eu-west-3");
    }

    #[tokio::test]
    async fn a_region_cannot_change_the_host() {
        let s = Session { credentials: Credentials::new("a", "b", None), region: None };
        for region in ["", "x.evil.example/", "eu-west-3@evil", "EU"] {
            let e = s.query(&EC2, region, "DescribeRegions", &[]).await.unwrap_err();
            assert!(e.to_string().contains("invalid AWS region"), "{region}");
        }
    }
}
