//! Runs the real `kxn` binary against a local HTTP server standing in for the
//! telemetry collector: on by default with a one-time notice, the exact body
//! when on, nothing at all when off, and the exit code unchanged either way.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const INSTALL_ID: &str = "0b7f1f4e-8f2a-4c4e-9d55-3f0a8a6b2c11";

/// One-request server: sends the request body back through the channel.
fn collector() -> (String, mpsc::Receiver<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/events", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            let _ = stream.write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = tx.send((
                request_line.trim().to_string(),
                String::from_utf8(body).unwrap(),
            ));
        }
    });
    (url, rx)
}

/// A rules dir with two rules: one passes, one fails.
fn rules(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("acme-private.toml"),
        r#"
[metadata]
version = "1.0.0"
provider = "local"

[[rules]]
name = "acme-secret-rule-name"
description = "port must be 22"
level = 2
object = ""
  [[rules.conditions]]
  property = "port"
  condition = "EQUAL"
  value = 22

[[rules]]
name = "acme-other-rule"
description = "user must be nobody"
level = 2
object = ""
  [[rules.conditions]]
  property = "user"
  condition = "EQUAL"
  value = "nobody"
"#,
    )
    .unwrap();
}

/// Run `kxn` with a clean environment: no CI variables, own config dirs.
fn kxn(home: &Path, envs: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kxn"));
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .current_dir(home)
        .args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn scan_args(home: &Path) -> Vec<String> {
    let rules_dir = home.join("private-rules");
    rules(&rules_dir);
    vec![
        "scan".into(),
        "-R".into(),
        rules_dir.display().to_string(),
        "-r".into(),
        r#"{"port":22,"user":"root","host":"db.internal.example"}"#.into(),
    ]
}

/// Where kxn keeps `telemetry.toml` for this test home: `dirs::config_dir()`
/// follows `XDG_CONFIG_HOME` on Linux but is `~/Library/Application Support`
/// on macOS.
fn kxn_config_dir(home: &Path) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library").join("Application Support").join("kxn")
    } else {
        home.join("config").join("kxn")
    }
}

fn opt_in(home: &Path) {
    let dir = kxn_config_dir(home);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("telemetry.toml"),
        format!("enabled = true\ninstall_id = \"{INSTALL_ID}\"\n"),
    )
    .unwrap();
}

fn version() -> &'static str {
    option_env!("KXN_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

#[test]
fn sends_the_exact_documented_event_when_on() {
    let home = tempfile::tempdir().unwrap();
    opt_in(home.path());
    let (url, rx) = collector();
    let args = scan_args(home.path());
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = kxn(home.path(), &[("KXN_TELEMETRY_URL", &url)], &args);
    assert_eq!(
        out.status.code(),
        Some(1),
        "one violation: exit 1, as without telemetry"
    );

    let (line, body) = rx.recv_timeout(Duration::from_secs(5)).expect("an event");
    assert_eq!(line, "POST /v1/events HTTP/1.1");
    let expected = format!(
        concat!(
            r#"[{{"kind":"kxn","schema":1,"install_id":"{id}","version":"{v}","#,
            r#""os":"{os}","arch":"{arch}","ci":false,"command":"scan","#,
            r#""outcome":"violations","duration_bucket":"lt_1s","#,
            r#""rules_bucket":"1-9","failures_bucket":"1-9","providers":[],"frameworks":[]}}]"#
        ),
        id = INSTALL_ID,
        v = version(),
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
    );
    assert_eq!(body, expected);
    for leak in ["acme", "private-rules", "db.internal", "root", "nobody"] {
        assert!(!body.contains(leak), "{leak} leaked: {body}");
    }

    // Same run, telemetry off: same exit code and output, nothing sent.
    let off = kxn(
        home.path(),
        &[("KXN_TELEMETRY_URL", &url), ("DO_NOT_TRACK", "1")],
        &args,
    );
    assert_eq!(off.status.code(), out.status.code());
    assert_eq!(off.stdout, out.stdout);
    assert!(
        rx.recv_timeout(Duration::from_secs(1)).is_err(),
        "DO_NOT_TRACK=1 sent an event"
    );
}

#[test]
fn a_quick_scan_reports_only_the_scheme_and_ci() {
    let home = tempfile::tempdir().unwrap();
    let (url, rx) = collector();
    let rules_dir = home.path().join("private-rules");
    rules(&rules_dir);
    let rules_dir = rules_dir.display().to_string();
    // No stored answer: KXN_TELEMETRY=1 alone opts in and creates an install id.
    let out = kxn(
        home.path(),
        &[
            ("KXN_TELEMETRY_URL", &url),
            ("KXN_TELEMETRY", "1"),
            ("GITHUB_ACTIONS", "true"),
        ],
        &[
            "postgresql://admin:s3cret@127.0.0.1:1/payroll",
            "--framework",
            "nis2,acme-internal",
            "-R",
            &rules_dir,
        ],
    );
    assert_ne!(out.status.code(), Some(0), "no postgresql rules in the dir");
    let (_, body) = rx.recv_timeout(Duration::from_secs(5)).expect("an event");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v.as_array().map(Vec::len), Some(1), "{body}");
    let e = &v[0];
    assert_eq!(e["kind"], "kxn");
    assert_eq!(e["schema"], 1);
    assert_eq!(e["command"], "quick-scan");
    assert_eq!(e["providers"], serde_json::json!(["postgresql"]));
    assert_eq!(e["frameworks"], serde_json::json!(["nis2", "other"]));
    assert_eq!(e["ci"], true);
    assert!(e["outcome"] != "ok", "{body}");
    let id = e["install_id"].as_str().unwrap();
    assert_eq!(uuid_version(id), Some('4'), "{id}");
    for leak in [
        "admin",
        "s3cret",
        "127.0.0.1",
        "payroll",
        "acme",
        "private-rules",
    ] {
        assert!(!body.contains(leak), "{leak} leaked: {body}");
    }
}

fn uuid_version(id: &str) -> Option<char> {
    (id.len() == 36).then(|| id.chars().nth(14)).flatten()
}

#[test]
fn on_by_default_with_a_one_time_notice() {
    let home = tempfile::tempdir().unwrap();
    let (url, rx) = collector();
    let env = [("KXN_TELEMETRY_URL", url.as_str())];
    let out = kxn(home.path(), &env, &["list-providers"]);
    assert!(out.status.success());
    rx.recv_timeout(Duration::from_secs(5))
        .expect("on by default: an event");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("kxn telemetry off"), "{stderr}");
    assert!(stderr.contains("enabled = false"), "{stderr}");

    // The notice is shown once.
    let out = kxn(home.path(), &env, &["list-providers"]);
    rx.recv_timeout(Duration::from_secs(5)).expect("an event");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("anonymous usage"),
        "notice shown twice"
    );

    // `kxn telemetry off` stops it.
    let out = kxn(home.path(), &env, &["telemetry", "off"]);
    assert!(out.status.success());
    kxn(home.path(), &env, &["list-providers"]);
    assert!(
        rx.recv_timeout(Duration::from_secs(1)).is_err(),
        "sent after `telemetry off`"
    );
}

#[test]
fn kxn_toml_turns_it_off() {
    let home = tempfile::tempdir().unwrap();
    let (url, rx) = collector();
    std::fs::write(
        home.path().join("kxn.toml"),
        "[telemetry]\nenabled = false\n",
    )
    .unwrap();
    let out = kxn(
        home.path(),
        &[("KXN_TELEMETRY_URL", &url)],
        &["list-providers"],
    );
    assert!(out.status.success());
    assert!(
        rx.recv_timeout(Duration::from_secs(1)).is_err(),
        "sent despite [telemetry] enabled = false"
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_build_without_a_key_sends_nothing() {
    // Test builds carry no KXN_POSTHOG_KEY and no collector is set.
    if option_env!("KXN_POSTHOG_KEY").is_some() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let out = kxn(home.path(), &[], &["list-providers"]);
    assert!(out.status.success());
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!kxn_config_dir(home.path()).join("telemetry.toml").exists());
}

#[test]
fn an_unresponsive_collector_delays_exit_by_at_most_the_timeout() {
    let home = tempfile::tempdir().unwrap();
    opt_in(home.path());
    // Accepts connections, never answers.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/events", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in listener.incoming() {
            held.push(s);
        }
    });
    let start = Instant::now();
    let out = kxn(
        home.path(),
        &[("KXN_TELEMETRY_URL", &url)],
        &["list-providers"],
    );
    assert!(out.status.success());
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "took {:?}",
        start.elapsed()
    );
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn status_prints_the_decision_and_a_sample_body() {
    let home = tempfile::tempdir().unwrap();
    let collector = [("KXN_TELEMETRY_URL", "http://127.0.0.1:9/v1/events")];
    let out = kxn(home.path(), &collector, &["telemetry", "status"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Telemetry: on"), "{text}");
    assert!(text.contains("default"), "{text}");
    assert!(text.contains(r#"[{"kind":"kxn","schema":1,"#), "{text}");

    let out = kxn(home.path(), &[], &["telemetry", "off"]);
    assert!(out.status.success());
    let out = kxn(home.path(), &[], &["telemetry", "status"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Telemetry: off"), "{text}");

    let out = kxn(home.path(), &[("DO_NOT_TRACK", "1")], &["telemetry", "on"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("DO_NOT_TRACK"), "{text}");
    let out = kxn(home.path(), &[], &["telemetry", "status"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Telemetry: on"), "{text}");
    assert!(
        !text.contains("00000000-0000-0000-0000-000000000000"),
        "{text}"
    );
}
