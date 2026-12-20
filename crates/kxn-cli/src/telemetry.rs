//! Anonymous usage statistics, on by default in release builds.
//!
//! Turned off by `[telemetry] enabled = false` in kxn.toml, `kxn telemetry
//! off`, `KXN_TELEMETRY=0` or `DO_NOT_TRACK=1`; the first run says so once.
//! Release builds send to PostHog with the project key the release workflow
//! compiles in (`KXN_POSTHOG_KEY`); a build without it sends nothing unless
//! `KXN_TELEMETRY_URL` names a collector. One small request at the end of a
//! command: what kxn
//! version ran, which command, which provider *schemes*, coarse counts and an
//! outcome category. Never a target, a host, a credential, a finding, a rule
//! name, a path or an error message. `docs/telemetry.md` lists every field.
//!
//! Sending never changes the output or the exit code of a command, waits at
//! most two seconds and fails silently (debug log only).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

/// PostHog project key compiled into release builds (a public client key,
/// `phc_...`). Absent from local builds, which then send nothing.
const POSTHOG_KEY: Option<&str> = option_env!("KXN_POSTHOG_KEY");
/// PostHog ingestion host of the kxn project (US cloud).
pub const POSTHOG_URL: &str = "https://us.i.posthog.com/batch/";
/// The PostHog event name of one command run.
const POSTHOG_EVENT: &str = "kxn_command";
/// Longest a command waits for the request at exit.
const TIMEOUT: Duration = Duration::from_secs(2);
/// Version of the event format, bumped when a field changes meaning.
pub const SCHEMA_VERSION: u32 = 1;

/// Environment variables set by common CI systems. `CI` itself is checked
/// separately because some people export `CI=false`.
const CI_VARS: &[&str] = &[
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "CIRCLECI",
    "TRAVIS",
    "JENKINS_URL",
    "TEAMCITY_VERSION",
    "TF_BUILD",
    "BITBUCKET_BUILD_NUMBER",
    "CODEBUILD_BUILD_ID",
    "DRONE",
    "APPVEYOR",
    "SEMAPHORE",
    "BUDDY",
    "WOODPECKER_CI",
    "HARNESS_BUILD_ID",
];

/// Compliance frameworks reported by name; anything else is sent as "other",
/// so a custom framework name never leaves the machine.
const KNOWN_FRAMEWORKS: &[&str] = &[
    "cis",
    "cis-controls",
    "cis-controls-v8",
    "cisa",
    "cisa-scuba",
    "dora",
    "gdpr",
    "grpc-security",
    "hipaa",
    "iso-27001",
    "nis2",
    "nist-800-53",
    "nist-sp-800-57",
    "owasp-api",
    "pci-dss",
    "soc2",
];

/// Flags whose URI value is a destination (alert, save, webhook), not a
/// scanned provider: their scheme is not reported.
const DESTINATION_FLAGS: &[&str] = &["alert", "save", "webhook"];

// ---------------------------------------------------------------- decision

/// What decided whether telemetry is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `DO_NOT_TRACK` is set: always off.
    DoNotTrack,
    /// `KXN_TELEMETRY=0|1`.
    Env,
    /// `[telemetry] enabled` in this kxn.toml.
    ProjectConfig(PathBuf),
    /// The answer stored in the user config dir (`kxn init`, `kxn telemetry on|off`).
    UserConfig(PathBuf),
    /// Nothing decided: on.
    Default,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::DoNotTrack => write!(f, "DO_NOT_TRACK environment variable"),
            Source::Env => write!(f, "KXN_TELEMETRY environment variable"),
            Source::ProjectConfig(p) => write!(f, "[telemetry] in {}", p.display()),
            Source::UserConfig(p) => write!(f, "{}", p.display()),
            Source::Default => write!(
                f,
                "default (on; `kxn telemetry off` or `[telemetry] enabled = false` turns it off)"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub enabled: bool,
    pub source: Source,
}

/// `1/true/yes/on` and `0/false/no/off`, any case; anything else is no answer.
fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// `DO_NOT_TRACK` set to anything but empty, `0` or `false`.
fn do_not_track(env: &dyn Fn(&str) -> Option<String>) -> bool {
    env("DO_NOT_TRACK")
        .map(|v| !v.trim().is_empty() && parse_bool(&v) != Some(false))
        .unwrap_or(false)
}

/// Precedence: `DO_NOT_TRACK` > `KXN_TELEMETRY` > kxn.toml `[telemetry]` >
/// the stored user answer > on.
pub fn decide(
    env: &dyn Fn(&str) -> Option<String>,
    project: Option<(bool, PathBuf)>,
    user: Option<(bool, PathBuf)>,
) -> Decision {
    if do_not_track(env) {
        return Decision {
            enabled: false,
            source: Source::DoNotTrack,
        };
    }
    if let Some(on) = env("KXN_TELEMETRY").as_deref().and_then(parse_bool) {
        return Decision {
            enabled: on,
            source: Source::Env,
        };
    }
    if let Some((on, path)) = project {
        return Decision {
            enabled: on,
            source: Source::ProjectConfig(path),
        };
    }
    if let Some((on, path)) = user {
        return Decision {
            enabled: on,
            source: Source::UserConfig(path),
        };
    }
    Decision {
        enabled: true,
        source: Source::Default,
    }
}

/// Running under a CI system.
pub fn is_ci(env: &dyn Fn(&str) -> Option<String>) -> bool {
    let ci = env("CI")
        .map(|v| !v.trim().is_empty() && parse_bool(&v) != Some(false))
        .unwrap_or(false);
    ci || CI_VARS
        .iter()
        .any(|v| env(v).is_some_and(|s| !s.trim().is_empty()))
}

fn real_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

// ---------------------------------------------------------------- storage

/// The user-level answer and install id, `<config dir>/kxn/telemetry.toml`.
#[derive(Debug, Default, Serialize, Deserialize)]
struct UserSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install_id: Option<String>,
    /// The one-time notice that telemetry is on by default was shown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    notice_shown: bool,
}

pub fn settings_path() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("kxn").join("telemetry.toml"))
}

fn load_settings() -> UserSettings {
    settings_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_settings(s: &UserSettings) -> Result<PathBuf> {
    let path = settings_path().context("no user config directory")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let body = format!(
        "# kxn anonymous usage statistics (docs/telemetry.md). Change with `kxn telemetry on|off`.\n{}",
        toml::to_string(s)?
    );
    std::fs::write(&path, body).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

/// `[telemetry] enabled` in the kxn.toml this run uses, if any.
fn project_setting() -> Option<(bool, PathBuf)> {
    let path = crate::config::discover_config()?;
    let text = std::fs::read_to_string(&path).ok()?;
    let value: toml::Value = toml::from_str(&text).ok()?;
    let on = value.get("telemetry")?.get("enabled")?.as_bool()?;
    Some((on, path))
}

/// The decision for this process.
pub fn current_decision() -> Decision {
    let user = load_settings()
        .enabled
        .and_then(|on| settings_path().map(|p| (on, p)));
    decide(&real_env, project_setting(), user)
}

fn valid_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|u| u.get_version_num() == 4)
}

/// The stored install id, created (random UUID v4) and stored if missing.
/// Falls back to a one-off id when the config dir is not writable.
fn install_id() -> String {
    let mut s = load_settings();
    if let Some(id) = s.install_id.as_deref().filter(|id| valid_id(id)) {
        return id.to_string();
    }
    let id = uuid::Uuid::new_v4().to_string();
    s.install_id = Some(id.clone());
    if let Err(e) = save_settings(&s) {
        tracing::debug!("telemetry: cannot store the install id: {e:#}");
    }
    id
}

/// Store the user's answer. Turning off also forgets the install id.
fn set_user_choice(on: bool) -> Result<PathBuf> {
    let mut s = load_settings();
    s.enabled = Some(on);
    if !on {
        s.install_id = None;
    }
    let path = save_settings(&s)?;
    if on {
        install_id();
    }
    Ok(path)
}

// ---------------------------------------------------------------- event

/// One command run, as sent: an event of kind `kxn`, schema 1, of the
/// collector (`api-rs/src/telemetry/event.rs` in Kexa Premium), which refuses
/// any field it does not know. Field order is the wire order.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Event {
    pub kind: &'static str,
    pub schema: u32,
    pub install_id: String,
    pub version: String,
    pub os: &'static str,
    pub arch: &'static str,
    pub ci: bool,
    pub command: String,
    pub outcome: &'static str,
    pub duration_bucket: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules_bucket: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failures_bucket: Option<&'static str>,
    pub providers: Vec<String>,
    pub frameworks: Vec<String>,
}

/// The request body: a JSON array of events (the collector takes up to 20
/// per request); kxn sends one per run.
pub type Batch = Vec<Event>;

/// `std::env::consts::OS`, or `other` for the systems the collector does
/// not list.
fn os_name() -> &'static str {
    match std::env::consts::OS {
        os @ ("linux" | "macos" | "windows" | "freebsd") => os,
        _ => "other",
    }
}

/// What the command recorded while it ran.
#[derive(Default)]
struct Run {
    command: Option<String>,
    start: Option<Instant>,
    schemes: BTreeSet<String>,
    frameworks: BTreeSet<String>,
    rules: Option<usize>,
    failures: usize,
}

static RUN: Mutex<Option<Run>> = Mutex::new(None);

/// Count buckets (the collector's): exact numbers would fingerprint an estate.
pub fn count_bucket(n: usize) -> &'static str {
    match n {
        0 => "0",
        1..=9 => "1-9",
        10..=99 => "10-99",
        100..=999 => "100-999",
        1000..=9999 => "1000-9999",
        _ => "10000+",
    }
}

pub fn duration_bucket(d: Duration) -> &'static str {
    match d.as_secs() {
        0 => "lt_1s",
        1..=9 => "1s_10s",
        10..=59 => "10s_1m",
        60..=599 => "1m_10m",
        _ => "gt_10m",
    }
}

/// The scheme of a URI, only when it names a provider kxn knows: a URI with
/// credentials, host and path yields `postgresql`, never anything else.
pub fn scheme_of(value: &str) -> Option<String> {
    let (scheme, _) = value.split_once("://")?;
    let scheme = scheme.trim().to_ascii_lowercase();
    kxn_providers::config::URI_SCHEMES
        .iter()
        .find(|known| **known == scheme)
        .map(|s| s.to_string())
}

/// A framework filter value, or "other" for names kxn does not ship.
pub fn framework_name(value: &str) -> Option<String> {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() {
        return None;
    }
    Some(if KNOWN_FRAMEWORKS.contains(&v.as_str()) {
        v
    } else {
        "other".into()
    })
}

/// Provider schemes and framework names named on a command line. Every
/// other argument is ignored.
pub fn from_args(args: &[String]) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut schemes = BTreeSet::new();
    let mut frameworks = BTreeSet::new();
    let mut prev_flag: Option<String> = None;
    for arg in args {
        let (flag, value) = match arg.strip_prefix("--") {
            Some(rest) => match rest.split_once('=') {
                Some((f, v)) => (Some(f.to_string()), Some(v)),
                None => (None, None),
            },
            None => (prev_flag.clone(), Some(arg.as_str())),
        };
        if let Some(value) = value {
            let flag = flag.unwrap_or_default();
            if flag == "framework" {
                frameworks.extend(value.split(',').filter_map(framework_name));
            } else if !DESTINATION_FLAGS.iter().any(|d| flag.contains(d)) {
                schemes.extend(scheme_of(value));
            }
        }
        prev_flag = arg
            .strip_prefix("--")
            .filter(|r| !r.contains('='))
            .map(str::to_string);
    }
    (schemes, frameworks)
}

/// Start recording a run of `command`. Arguments are read only for provider
/// schemes and framework names.
pub fn begin(command: &str, args: &[String]) {
    let (schemes, frameworks) = from_args(args);
    if let Ok(mut run) = RUN.lock() {
        *run = Some(Run {
            command: Some(command.to_string()),
            start: Some(Instant::now()),
            schemes,
            frameworks,
            ..Default::default()
        });
    }
}

/// Add the counts of one rule evaluation pass.
pub fn record_results(rules: usize, failures: usize) {
    if let Ok(mut guard) = RUN.lock() {
        if let Some(run) = guard.as_mut() {
            run.rules = Some(run.rules.unwrap_or(0) + rules);
            run.failures += failures;
        }
    }
}

/// The category of an error, never its message.
pub fn outcome_of(result: &Result<()>) -> &'static str {
    let Err(e) = result else { return "ok" };
    let text = format!("{e:#}").to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| text.contains(w));
    if has(&["violation(s) found"]) {
        "violations"
    } else if has(&[
        "unauthorized",
        "forbidden",
        "401",
        "403",
        "authentication",
        "auth failed",
        "permission denied",
        "access denied",
        "credential",
        "password",
        "token",
    ]) {
        "auth"
    } else if has(&[
        "connect",
        "timed out",
        "timeout",
        "dns",
        "resolve",
        "unreachable",
        "network",
        "refused",
        "tls",
        "certificate",
        "broken pipe",
        "reset by peer",
    ]) {
        "network"
    } else if has(&[
        "parse",
        "toml",
        "config",
        "invalid",
        "unknown",
        "does not exist",
        "no such file",
        "not a directory",
        "missing",
        "expected",
    ]) {
        "config"
    } else {
        "other"
    }
}

fn build_event(run: &Run, install_id: String, outcome: &'static str, ci: bool) -> Event {
    Event {
        kind: "kxn",
        schema: SCHEMA_VERSION,
        install_id,
        version: crate::VERSION.to_string(),
        os: os_name(),
        arch: std::env::consts::ARCH,
        ci,
        command: run.command.clone().unwrap_or_else(|| "unknown".into()),
        outcome,
        duration_bucket: duration_bucket(run.start.map(|s| s.elapsed()).unwrap_or_default()),
        rules_bucket: run.rules.map(count_bucket),
        failures_bucket: run.rules.map(|_| count_bucket(run.failures)),
        providers: run.schemes.iter().cloned().collect(),
        frameworks: run.frameworks.iter().cloned().collect(),
    }
}

/// Where events go: a collector named by `KXN_TELEMETRY_URL` (Kexa collector
/// format), else PostHog when this build carries a key, else nowhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Collector(String),
    PostHog(&'static str),
    None,
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Collector(u) => write!(f, "{u}"),
            Endpoint::PostHog(_) => write!(f, "{POSTHOG_URL} (PostHog)"),
            Endpoint::None => write!(f, "none: this build has no telemetry key, nothing is sent"),
        }
    }
}

fn endpoint_from(collector: Option<String>, key: Option<&'static str>) -> Endpoint {
    if let Some(u) = collector.filter(|u| !u.trim().is_empty()) {
        return Endpoint::Collector(u);
    }
    match key.filter(|k| k.starts_with("phc_")) {
        Some(k) => Endpoint::PostHog(k),
        None => Endpoint::None,
    }
}

fn endpoint() -> Endpoint {
    endpoint_from(real_env("KXN_TELEMETRY_URL"), POSTHOG_KEY)
}

/// The PostHog `/batch/` body for one event. The install id is the
/// distinct id; no person profile is created and no location is derived
/// from the request address.
pub fn posthog_body(key: &str, event: &Event) -> serde_json::Value {
    let mut props = serde_json::to_value(event).unwrap_or_default();
    if let Some(map) = props.as_object_mut() {
        map.remove("install_id");
        map.insert("$process_person_profile".into(), false.into());
        map.insert("$geoip_disable".into(), true.into());
        map.insert("$lib".into(), "kxn".into());
        map.insert("$lib_version".into(), crate::VERSION.into());
    }
    serde_json::json!({
        "api_key": key,
        "batch": [{
            "event": POSTHOG_EVENT,
            "distinct_id": event.install_id,
            "properties": props,
        }]
    })
}

const NOTICE: &str = "kxn sends anonymous usage statistics (command, provider types, coarse \
counts, version, OS; never targets, hosts, credentials, findings or paths) to help improve it. \
Turn it off with `kxn telemetry off`, `[telemetry] enabled = false` in kxn.toml, or \
DO_NOT_TRACK=1. Details: https://github.com/kexa-io/kxn/blob/main/docs/telemetry.md";

/// Say once, on stderr, that telemetry is on by default.
fn notice_once() {
    let mut s = load_settings();
    if s.notice_shown {
        return;
    }
    eprintln!("\n{NOTICE}");
    s.notice_shown = true;
    if let Err(e) = save_settings(&s) {
        tracing::debug!("telemetry: cannot record the notice: {e:#}");
    }
}

/// The outcome of a quick scan, which reports violations (1) and an unread
/// target (2) through its exit code rather than an error.
pub fn quick_outcome(result: &Result<()>, code: i32) -> &'static str {
    match (result, code) {
        (Ok(()), 0) => "ok",
        (Ok(()), 1) => "violations",
        (Ok(()), _) => "other",
        (Err(_), _) => outcome_of(result),
    }
}

/// Send the event of this run if telemetry is on. Never fails, never waits
/// more than `TIMEOUT`.
pub async fn finish(result: &Result<()>) {
    finish_with(outcome_of(result)).await
}

/// [`finish`] with an outcome the caller already knows.
pub async fn finish_with(outcome: &'static str) {
    let Some(run) = RUN.lock().ok().and_then(|mut r| r.take()) else {
        return;
    };
    let decision = current_decision();
    if !decision.enabled {
        return;
    }
    let target = endpoint();
    if target == Endpoint::None {
        return;
    }
    if decision.source == Source::Default {
        // Nobody reads the output of a background update: no notice there,
        // and nothing sent before the notice was shown.
        if !crate::auto_update::is_child() {
            notice_once();
        } else if !load_settings().notice_shown {
            return;
        }
    }
    let event = build_event(&run, install_id(), outcome, is_ci(&real_env));
    let (url, body) = match &target {
        Endpoint::Collector(u) => (
            u.clone(),
            serde_json::to_value(vec![event]).unwrap_or_default(),
        ),
        Endpoint::PostHog(key) => (POSTHOG_URL.to_string(), posthog_body(key, &event)),
        Endpoint::None => return,
    };
    let send = async {
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(TIMEOUT)
            .user_agent(format!("kxn/{}", crate::VERSION))
            .build()?;
        client
            .post(&url)
            .json(&body)
            .send()
            .await?
            .error_for_status()?;
        Ok::<_, reqwest::Error>(())
    };
    match tokio::time::timeout(TIMEOUT, send).await {
        Ok(Ok(())) => tracing::debug!("telemetry: event sent to {url}"),
        Ok(Err(e)) => tracing::debug!("telemetry: not sent: {e}"),
        Err(_) => tracing::debug!("telemetry: not sent: timed out"),
    }
}

// ---------------------------------------------------------------- kxn init

/// At the end of `kxn init`: say what the current setting is and how to change it.
pub fn ask_on_init(_no_input: bool) {
    let d = current_decision();
    if d.enabled {
        println!("\n{NOTICE}");
        if d.source == Source::Default {
            let mut st = load_settings();
            st.notice_shown = true;
            let _ = save_settings(&st);
        }
    } else {
        println!(
            "\nTelemetry: off ({}). `kxn telemetry on` turns it on.",
            d.source
        );
    }
}

// ---------------------------------------------------------------- kxn telemetry

#[derive(Args)]
pub struct TelemetryArgs {
    #[command(subcommand)]
    pub action: TelemetryAction,
}

#[derive(Subcommand)]
pub enum TelemetryAction {
    /// Send anonymous usage statistics (the default)
    On,
    /// Stop sending, and forget the install id
    Off,
    /// Show the decision, what made it, and the exact JSON that would be sent
    Status,
}

/// The body `status` shows: what `kxn postgresql://... --framework nis2` would send.
pub fn sample_batch(install_id: String, ci: bool) -> Batch {
    let run = Run {
        command: Some("quick-scan".into()),
        start: None,
        schemes: ["postgresql".to_string()].into(),
        frameworks: ["nis2".to_string()].into(),
        rules: Some(42),
        failures: 3,
    };
    let mut event = build_event(&run, install_id, "ok", ci);
    event.duration_bucket = "1s_10s";
    vec![event]
}

pub fn run(args: TelemetryArgs) -> Result<()> {
    match args.action {
        TelemetryAction::On | TelemetryAction::Off => {
            let on = matches!(args.action, TelemetryAction::On);
            let path = set_user_choice(on)?;
            println!(
                "Telemetry {} (saved in {})",
                if on { "on" } else { "off" },
                path.display()
            );
            let now = current_decision();
            if now.enabled != on {
                println!(
                    "Note: {} overrides this setting, so telemetry is {}.",
                    now.source,
                    if now.enabled { "on" } else { "off" }
                );
            }
        }
        TelemetryAction::Status => {
            let d = current_decision();
            println!("Telemetry: {}", if d.enabled { "on" } else { "off" });
            println!("Decided by: {}", d.source);
            if let Some(p) = settings_path() {
                println!("Settings:  {}", p.display());
            }
            println!("Endpoint:  {}", endpoint());
            let id = load_settings()
                .install_id
                .filter(|id| valid_id(id))
                .unwrap_or_else(|| uuid::Uuid::nil().to_string());
            println!(
                "\nA `kxn postgresql://... --framework nis2` run would send exactly this body \
                 (the install id is all zeros until a first run creates it):"
            );
            let batch = sample_batch(id, is_ci(&real_env));
            let body = match endpoint() {
                Endpoint::PostHog(key) => posthog_body(key, &batch[0]),
                _ => serde_json::to_value(&batch)?,
            };
            println!("{}", serde_json::to_string(&body)?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn on_by_default() {
        let d = decide(&env_of(&[]), None, None);
        assert_eq!(
            d,
            Decision {
                enabled: true,
                source: Source::Default
            }
        );
    }

    #[test]
    fn kxn_toml_turns_it_off() {
        let d = decide(&env_of(&[]), Some((false, p("kxn.toml"))), None);
        assert_eq!(
            d,
            Decision {
                enabled: false,
                source: Source::ProjectConfig(p("kxn.toml"))
            }
        );
    }

    #[test]
    fn endpoint_needs_a_collector_or_a_key() {
        assert_eq!(endpoint_from(None, None), Endpoint::None);
        assert_eq!(endpoint_from(Some(" ".into()), None), Endpoint::None);
        assert_eq!(endpoint_from(None, Some("not-a-key")), Endpoint::None);
        assert_eq!(
            endpoint_from(None, Some("phc_abc")),
            Endpoint::PostHog("phc_abc")
        );
        assert_eq!(
            endpoint_from(
                Some("http://127.0.0.1:8099/v1/events".into()),
                Some("phc_abc")
            ),
            Endpoint::Collector("http://127.0.0.1:8099/v1/events".into())
        );
    }

    #[test]
    fn posthog_body_carries_no_person() {
        let batch = sample_batch(uuid::Uuid::nil().to_string(), false);
        let body = posthog_body("phc_test", &batch[0]);
        assert_eq!(body["api_key"], "phc_test");
        let ev = &body["batch"][0];
        assert_eq!(ev["event"], "kxn_command");
        assert_eq!(ev["distinct_id"], uuid::Uuid::nil().to_string());
        let props = ev["properties"].as_object().unwrap();
        assert_eq!(props["$process_person_profile"], false);
        assert_eq!(props["$geoip_disable"], true);
        assert_eq!(props["command"], "quick-scan");
        assert_eq!(props["providers"][0], "postgresql");
        assert!(!props.contains_key("install_id"));
        for k in props.keys() {
            assert!(
                !["$ip", "$set", "email", "name", "host", "target"].contains(&k.as_str()),
                "{k}"
            );
        }
    }

    #[test]
    fn do_not_track_beats_everything() {
        let env = env_of(&[("DO_NOT_TRACK", "1"), ("KXN_TELEMETRY", "1")]);
        let d = decide(&env, Some((true, p("kxn.toml"))), Some((true, p("u"))));
        assert_eq!(
            d,
            Decision {
                enabled: false,
                source: Source::DoNotTrack
            }
        );
        // DO_NOT_TRACK=0 or empty is not a request.
        for v in ["0", "", "false"] {
            let d = decide(
                &env_of(&[("DO_NOT_TRACK", v), ("KXN_TELEMETRY", "1")]),
                None,
                None,
            );
            assert_eq!(
                d,
                Decision {
                    enabled: true,
                    source: Source::Env
                }
            );
        }
    }

    #[test]
    fn env_beats_config_files() {
        let d = decide(
            &env_of(&[("KXN_TELEMETRY", "0")]),
            Some((true, p("kxn.toml"))),
            Some((true, p("u"))),
        );
        assert_eq!(
            d,
            Decision {
                enabled: false,
                source: Source::Env
            }
        );
        let d = decide(
            &env_of(&[("KXN_TELEMETRY", "1")]),
            None,
            Some((false, p("u"))),
        );
        assert_eq!(
            d,
            Decision {
                enabled: true,
                source: Source::Env
            }
        );
        // An unreadable value is no answer: the next level decides.
        let d = decide(
            &env_of(&[("KXN_TELEMETRY", "maybe")]),
            None,
            Some((true, p("u"))),
        );
        assert_eq!(
            d,
            Decision {
                enabled: true,
                source: Source::UserConfig(p("u"))
            }
        );
    }

    #[test]
    fn project_config_beats_user_answer() {
        let d = decide(
            &env_of(&[]),
            Some((false, p("kxn.toml"))),
            Some((true, p("u"))),
        );
        assert_eq!(
            d,
            Decision {
                enabled: false,
                source: Source::ProjectConfig(p("kxn.toml"))
            }
        );
        let d = decide(&env_of(&[]), None, Some((true, p("u"))));
        assert_eq!(
            d,
            Decision {
                enabled: true,
                source: Source::UserConfig(p("u"))
            }
        );
    }

    #[test]
    fn ci_is_detected() {
        for var in [
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "JENKINS_URL",
            "TF_BUILD",
        ] {
            let env = env_of(&[(var, "true")]);
            assert!(is_ci(&env), "{var}");
        }
        assert!(!is_ci(&env_of(&[("CI", "false")])));
    }

    #[test]
    fn a_uri_yields_only_its_scheme() {
        let uri = "postgresql://admin:s3cret@db.internal.example:5432/payroll?sslmode=disable";
        assert_eq!(scheme_of(uri).as_deref(), Some("postgresql"));
        assert_eq!(
            scheme_of("SSH://root:pw@10.0.0.4/etc/ssh").as_deref(),
            Some("ssh")
        );
        assert_eq!(scheme_of("mycorp-secret://x"), None, "unknown scheme");
        assert_eq!(scheme_of("/home/alice/rules"), None);

        let args: Vec<String> = [
            "kxn",
            uri,
            "--alert",
            "slack://hooks.slack.com/T000/B000/XXXX",
            "--save=postgresql://u:p@metrics.example/kxn",
            "-R",
            "/home/alice/private-rules",
            "--framework",
            "NIS2,acme-internal",
            "--framework=soc2",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let (schemes, frameworks) = from_args(&args);
        assert_eq!(schemes.into_iter().collect::<Vec<_>>(), vec!["postgresql"]);
        assert_eq!(
            frameworks.into_iter().collect::<Vec<_>>(),
            vec!["nis2", "other", "soc2"]
        );

        let run = Run {
            command: Some("quick-scan".into()),
            schemes: from_args(&args).0,
            frameworks: from_args(&args).1,
            rules: Some(12),
            failures: 2,
            ..Default::default()
        };
        let json = serde_json::to_string(&build_event(
            &run,
            uuid::Uuid::nil().to_string(),
            "ok",
            false,
        ))
        .unwrap();
        for secret in [
            "admin",
            "s3cret",
            "db.internal",
            "5432",
            "payroll",
            "alice",
            "slack",
            "metrics",
            "acme",
        ] {
            assert!(!json.contains(secret), "{secret} leaked: {json}");
        }
    }

    #[test]
    fn errors_become_categories() {
        let cat = |m: &str| outcome_of(&Err(anyhow::anyhow!("{m}")));
        assert_eq!(outcome_of(&Ok(())), "ok");
        assert_eq!(cat("Scan failed: 3 violation(s) found"), "violations");
        assert_eq!(
            cat("password authentication failed for user \"bob\""),
            "auth"
        );
        assert_eq!(
            cat("error connecting to db.example:5432: Connection refused"),
            "network"
        );
        assert_eq!(cat("Failed to parse /home/bob/kxn.toml"), "config");
        assert_eq!(cat("something odd"), "other");
        assert_eq!(quick_outcome(&Ok(()), 0), "ok");
        assert_eq!(quick_outcome(&Ok(()), 1), "violations");
        assert_eq!(quick_outcome(&Ok(()), 2), "other");
        assert_eq!(
            quick_outcome(&Err(anyhow::anyhow!("connection refused")), 0),
            "network"
        );
    }

    #[test]
    fn buckets() {
        assert_eq!(count_bucket(0), "0");
        assert_eq!(count_bucket(9), "1-9");
        assert_eq!(count_bucket(10), "10-99");
        assert_eq!(count_bucket(42), "10-99");
        assert_eq!(count_bucket(5000), "1000-9999");
        assert_eq!(count_bucket(123_456), "10000+");
        assert_eq!(duration_bucket(Duration::from_millis(300)), "lt_1s");
        assert_eq!(duration_bucket(Duration::from_secs(5)), "1s_10s");
        assert_eq!(duration_bucket(Duration::from_secs(30)), "10s_1m");
        assert_eq!(duration_bucket(Duration::from_secs(75)), "1m_10m");
        assert_eq!(duration_bucket(Duration::from_secs(3600)), "gt_10m");
    }

    #[test]
    fn sample_matches_the_documented_shape() {
        let json =
            serde_json::to_value(sample_batch(uuid::Uuid::nil().to_string(), false)).unwrap();
        let keys: Vec<&str> = json[0]
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        let mut expected = vec![
            "kind",
            "schema",
            "install_id",
            "version",
            "os",
            "arch",
            "ci",
            "command",
            "outcome",
            "duration_bucket",
            "rules_bucket",
            "failures_bucket",
            "providers",
            "frameworks",
        ];
        expected.sort();
        let mut keys = keys;
        keys.sort();
        assert_eq!(keys, expected);
    }
}
