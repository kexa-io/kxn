//! Daily background updates: the CVE database (on by default, once it
//! exists) and the kxn binary (only with `[update] binary = true`).
//!
//! Rule packs refresh on their own (`[rules] refresh`). What is due runs as a
//! detached `kxn update`, so the command in hand never waits for it, and
//! never uses a binary replaced halfway through. Nothing happens in CI or
//! with `KXN_AUTO_UPDATE=0`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::commands::update::{self, InstallMethod};

/// Set on the background process: it starts no update of its own, and is
/// reported as `auto-update` in the usage statistics.
const CHILD_VAR: &str = "KXN_AUTO_UPDATE_CHILD";

/// This process is a background update started by another kxn.
pub fn is_child() -> bool {
    std::env::var_os(CHILD_VAR).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Settings {
    cve: bool,
    binary: bool,
}

/// `KXN_AUTO_UPDATE` off, CI and the background process itself win over the
/// `[update]` section of kxn.toml.
fn settings(env: &dyn Fn(&str) -> Option<String>, cve: Option<bool>, binary: Option<bool>) -> Settings {
    let off = env("KXN_AUTO_UPDATE").is_some_and(|v| {
        matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off")
    });
    if off || env(CHILD_VAR).is_some() || crate::telemetry::is_ci(env) {
        return Settings { cve: false, binary: false };
    }
    Settings {
        cve: cve.unwrap_or(true),
        binary: binary.unwrap_or(false),
    }
}

/// `[update]` of kxn.toml, read leniently: a broken file is reported by the
/// command that needs it, and turns automatic updates off here.
fn file_settings(path: &Path) -> Option<(Option<bool>, Option<bool>)> {
    let value: toml::Value = toml::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let get = |k: &str| value.get("update").and_then(|u| u.get(k)).and_then(|v| v.as_bool());
    Some((get("cve"), get("binary")))
}

/// Claim today's update of `kind`. Creating the file is atomic, so of several
/// kxn started together only one gets it. Claims of earlier days are removed.
fn claim(dir: &Path, kind: &str, day: &str) -> bool {
    let prefix = format!(".auto-update-{kind}-");
    let name = format!("{prefix}{day}");
    let claimed = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(&name))
        .is_ok();
    if claimed {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let file = entry.file_name().to_string_lossy().into_owned();
            if file.starts_with(&prefix) && file != name {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    claimed
}

/// Start what is due today, in the background. Never fails the command.
pub fn start() {
    let config = crate::config::discover_config();
    let (cve, binary) = match &config {
        Some(path) => match file_settings(path) {
            Some(s) => s,
            None => return,
        },
        None => (None, None),
    };
    let on = settings(&|k| std::env::var(k).ok(), cve, binary);
    if !on.cve && !on.binary {
        return;
    }
    let Some(dir) = dirs::cache_dir().map(|d| d.join("kxn")) else { return };
    let day = chrono::Utc::now().format("%Y%m%d").to_string();

    // The database is large: kept up to date, never created unasked.
    if on.cve
        && dir.join("cve.sqlite").exists()
        && !update::under_sudo()
        && claim(&dir, "cve", &day)
    {
        spawn(&config, "--cve-only");
    }
    if on.binary
        && matches!(update::detect_install_method(), InstallMethod::Manual(_))
        && !cfg!(windows)
        && update::unwritable_install_dir().is_none()
        && std::fs::create_dir_all(&dir).is_ok()
        && claim(&dir, "binary", &day)
    {
        spawn(&config, "--binary-only");
    }
}

fn spawn(config: &Option<PathBuf>, part: &str) {
    let Ok(exe) = std::env::current_exe() else { return };
    let mut cmd = Command::new(exe);
    // The same kxn.toml, so that its [telemetry] setting applies there too.
    if let Some(path) = config {
        cmd.arg("-c").arg(path);
    }
    cmd.args(["update", "--apply", part])
        .env(CHILD_VAR, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        // Its own process group: Ctrl+C on the command does not stop it.
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    match cmd.spawn() {
        Ok(_) => tracing::debug!("auto-update: started `kxn update --apply {part}`"),
        Err(e) => tracing::debug!("auto-update: not started: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(var: &'static str, value: &'static str) -> impl Fn(&str) -> Option<String> {
        move |k: &str| (k == var).then(|| value.to_string())
    }

    #[test]
    fn cve_by_default_binary_on_request() {
        let none = |_: &str| None;
        assert_eq!(settings(&none, None, None), Settings { cve: true, binary: false });
        assert_eq!(settings(&none, Some(false), Some(true)), Settings { cve: false, binary: true });
    }

    #[test]
    fn off_in_ci_by_variable_and_in_the_child() {
        let off = Settings { cve: false, binary: false };
        for (k, v) in [("KXN_AUTO_UPDATE", "0"), ("KXN_AUTO_UPDATE", "off"), ("CI", "true"), (CHILD_VAR, "1")] {
            assert_eq!(settings(&with(k, v), Some(true), Some(true)), off, "{k}={v}");
        }
        assert!(settings(&with("KXN_AUTO_UPDATE", "1"), None, None).cve);
    }

    #[test]
    fn one_claim_a_day() {
        let dir = tempfile::tempdir().unwrap();
        assert!(claim(dir.path(), "cve", "20261220"));
        assert!(!claim(dir.path(), "cve", "20261220"));
        assert!(claim(dir.path(), "binary", "20261220"), "kinds are independent");
        assert!(claim(dir.path(), "cve", "20261221"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2, "old claim removed");
    }

    #[test]
    fn a_broken_file_is_no_permission() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kxn.toml");
        std::fs::write(&path, "[update]\ncve = false\nbinary = true\n").unwrap();
        assert_eq!(file_settings(&path), Some((Some(false), Some(true))));
        std::fs::write(&path, "[update\ncve = false").unwrap();
        assert_eq!(file_settings(&path), None);
    }
}
