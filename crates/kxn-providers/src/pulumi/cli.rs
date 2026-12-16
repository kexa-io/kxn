//! Running `pulumi preview` without touching anything real.
//!
//! * **No deployment.** Only `stack init` and `preview` are run — never `up`,
//!   `refresh` or `destroy`.
//! * **No real backend.** The stack is a throwaway one in a fresh local file
//!   backend under a temporary directory (`PULUMI_BACKEND_URL=file://…`),
//!   with a random passphrase. The project's own `backend:` setting is
//!   dropped, and the project directory itself is not written to: the preview
//!   runs in a temporary directory that mirrors it with symbolic links (on
//!   Unix), so `Pulumi.<stack>.yaml` and the like land there.
//! * **No real credentials.** The child process gets a cleared environment
//!   (toolchain variables only), fake AWS keys, credential files pointing
//!   nowhere, and provider options that skip the account and credential checks
//!   (`aws:skipCredentialsValidation`, `skipRequestingAccountId`,
//!   `skipMetadataApiCheck`, `skipRegionValidation`), a fake GCP access token
//!   and Azure identity, and a Kubernetes provider that renders manifests to a
//!   directory instead of talking to a cluster.
//!
//! What still reaches the network: plugin downloads by Pulumi itself, and
//! invokes (data sources such as `aws.ec2.getAmi`) the program runs during
//! preview — which fail with the fake credentials, failing the preview.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use super::{source, Program, Target};
use crate::error::ProviderError;

const STACK: &str = "kxn-preview";
/// Environment variables the language toolchains need; everything else —
/// cloud credentials first — is withheld from the preview.
const ENV_KEEP: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ", "TMPDIR", "TEMP", "TMP", "TERM",
    "PULUMI_HOME", "VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "NODE_PATH", "NODE_OPTIONS",
    "NVM_DIR", "GOPATH", "GOROOT", "GOCACHE", "GOMODCACHE", "GOFLAGS", "GOPROXY", "JAVA_HOME", "MAVEN_HOME",
    "GRADLE_USER_HOME", "DOTNET_ROOT", "NUGET_PACKAGES", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
    // Windows
    "SystemRoot", "SYSTEMROOT", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "PATHEXT", "COMSPEC", "ProgramFiles",
];
const ENV_KEEP_PREFIX: &[&str] = &["LC_", "NPM_CONFIG_", "npm_config_", "YARN_", "PIP_", "UV_", "POETRY_"];

/// Fake but well-formed: the AWS provider only checks the shape when told
/// not to validate credentials.
const FAKE_AWS_KEY: &str = "kxn-preview-fake-access-key";
const FAKE_AWS_SECRET: &str = "kxn-preview-not-a-real-secret-key-000000";
const ZERO_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// The Pulumi CLI: `KXN_PULUMI_BIN`, else `pulumi` on the PATH, else the
/// installer's default location.
pub fn find_pulumi() -> Option<PathBuf> {
    if let Some(bin) = std::env::var_os("KXN_PULUMI_BIN") {
        return Some(PathBuf::from(bin));
    }
    let exe = if cfg!(windows) { "pulumi.exe" } else { "pulumi" };
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(exe);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    dirs::home_dir().map(|h| h.join(".pulumi").join("bin").join(exe)).filter(|p| p.is_file())
}

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        use sha2::{Digest, Sha256};
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let tag = hex::encode(&Sha256::digest(format!("{nanos}-{}", std::process::id()))[..6]);
        let dir = std::env::temp_dir().join(format!("kxn-pulumi-{tag}"));
        std::fs::create_dir_all(&dir)?;
        Ok(Scratch(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Does not follow the links of the mirrored project.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn random_secret() -> String {
    use sha2::{Digest, Sha256};
    let mut seed = Vec::new();
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let mut buf = [0u8; 32];
        if f.read_exact(&mut buf).is_ok() {
            seed.extend_from_slice(&buf);
        }
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    seed.extend_from_slice(format!("{nanos}-{}-{:p}", std::process::id(), &seed).as_bytes());
    hex::encode(Sha256::digest(&seed))
}

fn io_err(what: &str, e: impl std::fmt::Display) -> ProviderError {
    ProviderError::InvalidConfig(format!("pulumi preview: {what}: {e}"))
}

/// `Pulumi.yaml` without its top-level `backend:` block, so the throwaway
/// local backend is the one used.
fn without_backend(text: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in text.lines() {
        let top = !line.starts_with(' ') && !line.starts_with('\t') && !line.trim().is_empty();
        if top {
            skipping = line.starts_with("backend:");
        }
        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The project as seen by the preview: a directory of links to its entries,
/// with a `Pulumi.yaml` of our own.
fn mirror(project_dir: &Path, into: &Path) -> Result<PathBuf, ProviderError> {
    let project = source::project_file(project_dir)
        .ok_or_else(|| io_err("project", format!("{}: no Pulumi.yaml", project_dir.display())))?;
    let text = std::fs::read_to_string(&project).map_err(|e| io_err("Pulumi.yaml", e))?;
    let dir = into.join("project");
    std::fs::create_dir_all(&dir).map_err(|e| io_err("scratch", e))?;
    let abs = std::fs::canonicalize(project_dir).map_err(|e| io_err("project", e))?;
    for entry in std::fs::read_dir(&abs).map_err(|e| io_err("project", e))? {
        let entry = entry.map_err(|e| io_err("project", e))?;
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s == "Pulumi.yaml" || s == "Pulumi.yml" || (s.starts_with("Pulumi.") && (s.ends_with(".yaml") || s.ends_with(".yml"))) {
            continue;
        }
        link(&entry.path(), &dir.join(&name)).map_err(|e| io_err("mirroring the project", e))?;
    }
    std::fs::write(dir.join("Pulumi.yaml"), without_backend(&text)).map_err(|e| io_err("scratch", e))?;
    Ok(dir)
}

#[cfg(unix)]
fn link(from: &Path, to: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(from, to)
}

#[cfg(windows)]
fn link(from: &Path, to: &Path) -> std::io::Result<()> {
    if from.is_dir() {
        std::os::windows::fs::symlink_dir(from, to)
    } else {
        std::os::windows::fs::symlink_file(from, to)
    }
}

/// Plain values of the project's `Pulumi.<stack>.yaml`, minus secrets and
/// anything that would point a provider at real credentials or a real cluster.
fn stack_config(project_dir: &Path, stack: &str) -> Result<Map<String, Value>, ProviderError> {
    let path = ["yaml", "yml"].iter().map(|e| project_dir.join(format!("Pulumi.{stack}.{e}"))).find(|p| p.is_file()).ok_or_else(|| {
        ProviderError::InvalidConfig(format!("stack={stack}: no Pulumi.{stack}.yaml in {}", project_dir.display()))
    })?;
    let text = std::fs::read_to_string(&path).map_err(|e| io_err("stack config", e))?;
    let doc = yaml_rust2::YamlLoader::load_from_str(&text).map_err(|e| io_err("stack config", e))?;
    let json = doc.first().map(source::yaml_to_json).unwrap_or(Value::Null);
    let mut out = Map::new();
    if let Some(Value::Object(cfg)) = json.get("config") {
        for (k, v) in cfg {
            let secure = v.get("secure").is_some();
            if secure || is_credential_key(k) {
                continue;
            }
            out.insert(k.clone(), v.clone());
        }
    }
    Ok(out)
}

fn is_credential_key(key: &str) -> bool {
    let Some((pkg, name)) = key.split_once(':') else { return false };
    let name = name.to_ascii_lowercase();
    matches!(pkg, "aws" | "azure" | "azure-native" | "azuread" | "gcp" | "google-native" | "kubernetes")
        && ["profile", "accesskey", "secretkey", "token", "assumerole", "sharedcredentials", "sharedconfig",
            "clientsecret", "clientcertificate", "credentials", "kubeconfig", "context", "cluster", "endpoints",
            "usemsi", "useoidc", "oidc", "impersonate", "skip", "rendersyaml", "renderyaml"]
            .iter()
            .any(|w| name.contains(w))
}

fn kxn_config(scratch: &Path, user: Map<String, Value>, region: Option<&str>) -> Map<String, Value> {
    let mut cfg = user;
    // `?region=` first, then the stack's own `aws:region`, then a default.
    let region = region.map(String::from).or_else(|| cfg.get("aws:region").and_then(|v| v.as_str()).map(String::from)).unwrap_or_else(|| "us-east-1".into());
    let render = scratch.join("k8s-render").to_string_lossy().to_string();
    for (k, v) in [
        ("aws:region", Value::String(region)),
        ("aws:accessKey", Value::String(FAKE_AWS_KEY.into())),
        ("aws:secretKey", Value::String(FAKE_AWS_SECRET.into())),
        ("aws:skipCredentialsValidation", Value::Bool(true)),
        ("aws:skipRequestingAccountId", Value::Bool(true)),
        ("aws:skipMetadataApiCheck", Value::Bool(true)),
        ("aws:skipRegionValidation", Value::Bool(true)),
        ("gcp:accessToken", Value::String("kxn-preview-fake-token".into())),
        ("azure-native:subscriptionId", Value::String(ZERO_UUID.into())),
        ("azure-native:tenantId", Value::String(ZERO_UUID.into())),
        ("azure-native:clientId", Value::String(ZERO_UUID.into())),
        ("azure-native:clientSecret", Value::String("kxn-preview-fake".into())),
        ("kubernetes:renderYamlToDirectory", Value::String(render)),
    ] {
        cfg.insert(k.to_string(), v);
    }
    if !cfg.contains_key("gcp:project") {
        cfg.insert("gcp:project".into(), Value::String("kxn-preview".into()));
    }
    if !cfg.contains_key("azure-native:location") {
        cfg.insert("azure-native:location".into(), Value::String("westeurope".into()));
    }
    cfg
}

fn config_yaml(cfg: &Map<String, Value>) -> String {
    // JSON is YAML: each value is written as a JSON scalar or document.
    let mut out = String::from("config:\n");
    for (k, v) in cfg {
        out.push_str(&format!("  {}: {}\n", serde_json::to_string(k).unwrap_or_default(), serde_json::to_string(v).unwrap_or_default()));
    }
    out
}

fn command(bin: &Path, cwd: &Path, scratch: &Path, passphrase: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(cwd).env_clear();
    for (k, v) in std::env::vars_os() {
        let key = k.to_string_lossy();
        if ENV_KEEP.contains(&key.as_ref()) || ENV_KEEP_PREFIX.iter().any(|p| key.starts_with(p)) {
            cmd.env(&k, v);
        }
    }
    let none = scratch.join("none");
    cmd.env("PULUMI_BACKEND_URL", format!("file://{}", scratch.join("state").to_string_lossy()))
        .env("PULUMI_CONFIG_PASSPHRASE", passphrase)
        .env("PULUMI_SKIP_UPDATE_CHECK", "true")
        .env("PULUMI_SKIP_CONFIRMATIONS", "true")
        .env("AWS_ACCESS_KEY_ID", FAKE_AWS_KEY)
        .env("AWS_SECRET_ACCESS_KEY", FAKE_AWS_SECRET)
        .env("AWS_SHARED_CREDENTIALS_FILE", &none)
        .env("AWS_CONFIG_FILE", &none)
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("KUBECONFIG", &none)
        .env("AZURE_CONFIG_DIR", scratch.join("azure"))
        .env("CLOUDSDK_CONFIG", scratch.join("gcloud"))
        .stdin(Stdio::null());
    cmd
}

/// Run to completion, or kill it after `timeout`.
fn run(mut cmd: Command, timeout: Duration, what: &str) -> Result<(i32, String, String), ProviderError> {
    let out_path = std::env::temp_dir().join(format!("kxn-pulumi-{}-{}.out", std::process::id(), what));
    let err_path = out_path.with_extension("err");
    let out = std::fs::File::create(&out_path).map_err(|e| io_err(what, e))?;
    let err = std::fs::File::create(&err_path).map_err(|e| io_err(what, e))?;
    let mut child = cmd.stdout(out).stderr(err).spawn().map_err(|e| io_err(&format!("running {what}"), e))?;
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| io_err(what, e))? {
            break status;
        }
        if started.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&out_path);
            let _ = std::fs::remove_file(&err_path);
            return Err(io_err(what, format!("timed out after {}s (KXN_PULUMI_TIMEOUT)", timeout.as_secs())));
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let stdout = std::fs::read_to_string(&out_path).unwrap_or_default();
    let stderr = std::fs::read_to_string(&err_path).unwrap_or_default();
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&err_path);
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

/// The error lines of a failed preview: its JSON diagnostics when it printed
/// any, else the end of its stderr.
fn failure(stdout: &str, stderr: &str) -> String {
    let diags: Vec<String> = serde_json::from_str::<Value>(stdout)
        .ok()
        .and_then(|j| j.get("diagnostics").and_then(|d| d.as_array()).cloned())
        .unwrap_or_default()
        .iter()
        .filter(|d| d.get("severity").and_then(|s| s.as_str()) == Some("error"))
        .filter_map(|d| d.get("message").and_then(|m| m.as_str()).map(|m| m.trim().to_string()))
        .collect();
    if !diags.is_empty() {
        return diags.join("\n");
    }
    let lines: Vec<&str> = stderr.lines().chain(stdout.lines()).filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(15)..].join("\n")
}

pub fn version(bin: &Path) -> Option<String> {
    let out = Command::new(bin).arg("version").env("PULUMI_SKIP_UPDATE_CHECK", "true").output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string()).filter(|s| !s.is_empty())
}

/// `pulumi preview --json` of the project in `dir`, the safe way.
pub fn preview(bin: &Path, dir: &Path, target: &Target) -> Result<Program, ProviderError> {
    let timeout = Duration::from_secs(
        std::env::var("KXN_PULUMI_TIMEOUT").ok().and_then(|t| t.parse().ok()).unwrap_or(1800),
    );
    let scratch = Scratch::new().map_err(|e| io_err("scratch directory", e))?;
    std::fs::create_dir_all(scratch.0.join("state")).map_err(|e| io_err("scratch", e))?;
    let workdir = mirror(dir, &scratch.0)?;
    let passphrase = random_secret();

    let user = match &target.stack {
        Some(stack) => stack_config(dir, stack)?,
        None => Map::new(),
    };
    let cfg = kxn_config(&scratch.0, user, target.region.as_deref());
    let cfg_path = scratch.0.join("kxn-preview.yaml");
    std::fs::write(&cfg_path, config_yaml(&cfg)).map_err(|e| io_err("config", e))?;

    let mut init = command(bin, &workdir, &scratch.0, &passphrase);
    init.args(["stack", "init", STACK, "--non-interactive"]);
    let (code, out, err) = run(init, Duration::from_secs(120), "stack-init")?;
    if code != 0 {
        return Err(ProviderError::InvalidConfig(format!("pulumi stack init failed:\n{}", failure(&out, &err))));
    }

    let mut cmd = command(bin, &workdir, &scratch.0, &passphrase);
    cmd.args(["preview", "--stack", STACK, "--json", "--non-interactive", "--config-file"]).arg(&cfg_path);
    let (code, out, err) = run(cmd, timeout, "preview")?;
    if code != 0 {
        return Err(ProviderError::InvalidConfig(format!("pulumi preview failed:\n{}", failure(&out, &err))));
    }
    let json: Value = serde_json::from_str(&out).map_err(|e| io_err("reading the preview JSON", e))?;
    // Keep the preview, to scan it again later with --preview-file or to
    // archive what was judged.
    if let Some(path) = std::env::var_os("KXN_PULUMI_SAVE_PREVIEW") {
        std::fs::write(&path, &out).map_err(|e| io_err("KXN_PULUMI_SAVE_PREVIEW", e))?;
    }
    let mut program = source::parse_json(&json).map_err(|e| io_err("preview JSON", e))?;
    if let Some(project) = source::project_file(dir) {
        if source::project_runtime(&project) == "yaml" {
            source::annotate_yaml_sources(&mut program.resources, &project);
        }
    }
    let v = version(bin).unwrap_or_else(|| "unknown version".into());
    program.notes.push(format!(
        "previewed with pulumi {v} on a throwaway stack (local backend, fake credentials); nothing was deployed"
    ));
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_project_backend_is_dropped() {
        let y = "name: p\nbackend:\n  url: https://api.pulumi.com\nruntime: yaml\n";
        assert_eq!(without_backend(y), "name: p\nruntime: yaml\n");
    }

    #[test]
    fn credential_keys_never_reach_the_preview() {
        for k in ["aws:profile", "aws:accessKey", "aws:assumeRole", "azure-native:clientSecret", "gcp:credentials", "kubernetes:kubeconfig", "kubernetes:context", "aws:endpoints"] {
            assert!(is_credential_key(k), "{k}");
        }
        for k in ["aws:region", "gcp:project", "myproj:dbSize"] {
            assert!(!is_credential_key(k), "{k}");
        }
    }

    #[test]
    fn our_settings_override_the_stack_ones() {
        let mut user = Map::new();
        user.insert("aws:region".into(), Value::String("eu-west-3".into()));
        let cfg = kxn_config(Path::new("/tmp/x"), user, None);
        assert_eq!(cfg["aws:region"], "eu-west-3");
        assert_eq!(cfg["aws:skipCredentialsValidation"], true);
        let cfg = kxn_config(Path::new("/tmp/x"), Map::new(), Some("ap-south-1"));
        assert_eq!(cfg["aws:region"], "ap-south-1");
    }
}
