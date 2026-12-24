//! A small Kubernetes API client that signs in like `kubectl`.

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::error::ProviderError;

const POD_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// Read-only access to one cluster.
pub struct Client {
    api: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl Client {
    /// The kubeconfig's context (the current one when `None`), or the service
    /// account of the pod this program runs in.
    pub fn sign_in(context: Option<&str>) -> Result<Self> {
        let paths = crate::kubeconfig::kubeconfig_paths();
        if !paths.is_empty() {
            let r = crate::kubeconfig::resolve(&paths, context)?;
            return Self::new(|k| r.settings.get(k).and_then(Value::as_str).map(String::from));
        }
        match (context, std::env::var("KUBERNETES_SERVICE_HOST")) {
            (None, Ok(host)) => {
                let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
                let host = if host.contains(':') { format!("[{host}]") } else { host };
                Self::new(|k| match k {
                    "K8S_API_URL" => Some(format!("https://{host}:{port}")),
                    "K8S_CA_FILE" => Some(format!("{POD_ACCOUNT}/ca.crt")),
                    "K8S_TOKEN_FILE" => Some(format!("{POD_ACCOUNT}/token")),
                    _ => None,
                })
            }
            _ => bail!("no kubeconfig found ($KUBECONFIG or ~/.kube/config)"),
        }
    }

    fn new(setting: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut http = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(60));
        if setting("K8S_INSECURE").as_deref() == Some("true") {
            http = http.danger_accept_invalid_certs(true);
        } else if let Some(ca) = setting("K8S_CA_FILE") {
            let pem = read_pem_material(&ca).context("the certificate authority of the cluster cannot be read")?;
            for cert in reqwest::Certificate::from_pem_bundle(&pem).context("certificate authority of the cluster")? {
                http = http.add_root_certificate(cert);
            }
        }
        if let (Some(cert), Some(key)) = (setting("K8S_CLIENT_CERT"), setting("K8S_CLIENT_KEY")) {
            http = http.identity(client_identity(&cert, &key)?);
        }
        let token = match (setting("K8S_TOKEN"), setting("K8S_TOKEN_FILE")) {
            (Some(t), _) => Some(t),
            (None, Some(f)) => Some(std::fs::read_to_string(&f).with_context(|| f)?),
            _ => None,
        };
        Ok(Self {
            api: setting("K8S_API_URL").context("the cluster has no address")?.trim_end_matches('/').to_string(),
            token: token.map(|t| t.trim().to_string()),
            http: http.build()?,
        })
    }

    /// One read of the API.
    pub async fn get(&self, path: &str) -> Result<Value> {
        let mut request = self.http.get(format!("{}{path}", self.api));
        if let Some(t) = &self.token {
            request = request.bearer_auth(t);
        }
        let answer = request.send().await.with_context(|| format!("Kubernetes {path}"))?;
        let status = answer.status();
        let body = answer.text().await.with_context(|| format!("Kubernetes {path}"))?;
        let json: Option<Value> = serde_json::from_str(&body).ok();
        if !status.is_success() {
            let why = json.as_ref().and_then(|j| j["message"].as_str()).unwrap_or("no detail");
            bail!("Kubernetes {path}: {status}: {why}");
        }
        json.with_context(|| format!("Kubernetes {path}: unreadable answer"))
    }

    /// Every item of a list, 500 at a time. The API server leaves `kind` out
    /// of the items of a list; `kind` puts it back.
    pub async fn list(&self, path: &str, kind: &str) -> Result<Vec<Value>> {
        let mut out = vec![];
        let mut next = String::new();
        loop {
            let mut page = self.get(&format!("{path}?limit=500&continue={}", urlencoding::encode(&next))).await?;
            if let Some(items) = page["items"].as_array_mut() {
                for mut item in items.drain(..) {
                    item["kind"] = kind.into();
                    out.push(item);
                }
            }
            match page["metadata"]["continue"].as_str() {
                Some(t) if !t.is_empty() => next = t.to_string(),
                _ => return Ok(out),
            }
        }
    }
}

/// Read PEM material given as a file path, as inline PEM, or base64-encoded.
///
/// A kubeconfig stores certificates base64-encoded
/// (`certificate-authority-data`, `client-certificate-data`), while an operator
/// writing a config file by hand will point at a path — and a Kubernetes
/// manifest may inline the PEM itself. All three are the same material.
pub fn read_pem_material(value: &str) -> Option<Vec<u8>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("-----BEGIN") {
        return Some(trimmed.as_bytes().to_vec());
    }
    if let Ok(bytes) = std::fs::read(trimmed) {
        return Some(bytes);
    }
    use base64::Engine;
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed.as_bytes()) {
        if decoded.starts_with(b"-----BEGIN") {
            return Some(decoded);
        }
    }
    None
}

/// Build a TLS client identity from a certificate and its private key.
pub fn client_identity(cert: &str, key: &str) -> Result<reqwest::Identity, ProviderError> {
    let cert_pem = read_pem_material(cert).ok_or_else(|| {
        ProviderError::InvalidConfig(
            "K8S_CLIENT_CERT is neither a readable file, inline PEM, nor base64 PEM".into(),
        )
    })?;
    let key_pem = read_pem_material(key).ok_or_else(|| {
        ProviderError::InvalidConfig(
            "K8S_CLIENT_KEY is neither a readable file, inline PEM, nor base64 PEM".into(),
        )
    })?;

    // rustls wants one buffer carrying both.
    let mut bundle = Vec::with_capacity(cert_pem.len() + key_pem.len() + 1);
    bundle.extend_from_slice(&cert_pem);
    if !cert_pem.ends_with(b"\n") {
        bundle.push(b'\n');
    }
    bundle.extend_from_slice(&key_pem);

    reqwest::Identity::from_pem(&bundle)
        .map_err(|e| ProviderError::InvalidConfig(format!("client certificate/key: {}", e)))
}

