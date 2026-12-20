use anyhow::{Context, Result};
use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct UpdateArgs {
    /// Actually apply updates (default: dry-run, show what would happen)
    #[arg(long)]
    pub apply: bool,

    /// Only update rules (skip binary and CVE DB)
    #[arg(long)]
    pub rules_only: bool,

    /// Only update the kxn binary
    #[arg(long)]
    pub binary_only: bool,

    /// Only update the CVE database
    #[arg(long)]
    pub cve_only: bool,

    /// Force binary update even if installed via Homebrew (not recommended)
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug)]
pub(crate) enum InstallMethod {
    Homebrew,
    Cargo,
    #[allow(dead_code)]
    Manual(PathBuf),
    Unknown,
}

pub(crate) fn detect_install_method() -> InstallMethod {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return InstallMethod::Unknown,
    };

    let exe_str = exe.to_string_lossy();

    // Homebrew paths (Apple Silicon + Intel + Linuxbrew)
    if exe_str.contains("/homebrew/") || exe_str.contains("/Homebrew/")
        || exe_str.contains("/Cellar/") || exe_str.contains("/linuxbrew/")
    {
        return InstallMethod::Homebrew;
    }

    // Cargo
    if exe_str.contains("/.cargo/bin/") {
        return InstallMethod::Cargo;
    }

    InstallMethod::Manual(exe)
}

pub async fn run(args: UpdateArgs) -> Result<()> {
    let current_version = crate::VERSION;
    let install = detect_install_method();

    println!("kxn {} installed via {:?}", current_version, install);
    println!();

    let do_binary = !args.rules_only && !args.cve_only;
    let do_rules = !args.binary_only && !args.cve_only;
    let do_cve = !args.binary_only && !args.rules_only;

    // ── 1. Check binary update ──
    if do_binary {
        let latest = fetch_latest_version().await.ok();
        match &latest {
            Some(v) if crate::update_notice::is_newer(v, current_version) => {
                println!("Binary: {} → {} available", current_version, v);
                if matches!(install, InstallMethod::Homebrew) && !args.force {
                    println!("  Installed via Homebrew — run: brew upgrade kexa-io/tap/kxn");
                } else if !args.apply {
                    println!("  Run with --apply to download and install");
                } else if let Some(dir) = unwritable_install_dir() {
                    // Checked before downloading. Rules and the CVE database
                    // still update below, for this user.
                    println!(
                        "  {} is not writable by this user. Update the binary with:\n    sudo kxn update --apply --binary-only",
                        dir.display()
                    );
                } else {
                    update_binary(v, &install).await?;
                }
            }
            Some(_) => println!("Binary: up to date ({})", current_version),
            None => println!("Binary: could not check latest version"),
        }
        println!();
    }

    // Under sudo, rules and the CVE database belong to the user who ran sudo:
    // scans read them from that user's cache, not from /root/.cache.
    if args.apply && (do_rules || do_cve) {
        if let Some(user) = sudo_invoker() {
            return update_data_as(&user, do_rules, do_cve);
        }
    }

    // ── 2. Update rules ──
    if do_rules {
        let cache_dir = dirs::cache_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("kxn")
            .join("rules");

        if args.apply {
            println!("Rules: updating...");
            let pull_args = crate::commands::rules::PullArgs {
                dir: Some(cache_dir),
                repo: "kexa-io/kxn-rules".to_string(),
                branch: "main".to_string(),
                source: None,
                providers: vec![],
                force: false,
            };
            // Dispatch via rules::run to reuse logic
            crate::commands::rules::run(crate::commands::rules::RulesArgs {
                command: crate::commands::rules::RulesCommand::Pull(pull_args),
            }).await?;
        } else {
            println!("Rules: would update {} (use --apply)", cache_dir.display());
        }
        println!();
    }

    // ── 3. Update CVE DB ──
    if do_cve {
        if args.apply {
            println!("CVE database: syncing from NVD + CISA KEV + EPSS...");
            crate::commands::cve_update::run(crate::commands::cve_update::CveUpdateArgs {
                kev_only: false,
                epss_only: false,
                nvd_api_key: None,
                verbose: false,
            }).await?;
        } else {
            println!("CVE database: would sync NVD + CISA KEV + EPSS (use --apply)");
        }
    }

    Ok(())
}

/// kxn runs as root through sudo, for another user.
pub(crate) fn under_sudo() -> bool {
    sudo_invoker().is_some()
}

/// The user who ran `sudo kxn ...`, when kxn runs as root through sudo.
fn sudo_invoker() -> Option<String> {
    if !running_as_root() {
        return None;
    }
    std::env::var("SUDO_USER").ok().and_then(|u| plain_login(&u))
}

/// A login name safe to hand to `sudo -u`, and not root itself.
fn plain_login(name: &str) -> Option<String> {
    let name = name.trim();
    let plain = !name.is_empty()
        && name != "root"
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    plain.then(|| name.to_string())
}

fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // The owner of a file this process just created is its effective uid.
        let probe = std::env::temp_dir().join(format!("kxn-uid-{}", std::process::id()));
        let uid = std::fs::write(&probe, b"")
            .and_then(|_| std::fs::metadata(&probe))
            .map(|m| m.uid())
            .ok();
        let _ = std::fs::remove_file(&probe);
        uid == Some(0)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Update rules and the CVE database as `user`, with that user's home.
fn update_data_as(user: &str, do_rules: bool, do_cve: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    println!("Rules and CVE database: updating for user {user} (not root)");
    let mut parts: Vec<&str> = Vec::new();
    if do_rules {
        parts.push("--rules-only");
    }
    if do_cve {
        parts.push("--cve-only");
    }
    for part in parts {
        let status = std::process::Command::new("sudo")
            .args(["-u", user, "-H", "--"])
            .arg(&exe)
            .args(["update", "--apply", part])
            .status()
            .with_context(|| format!("could not run kxn as {user}"))?;
        if !status.success() {
            anyhow::bail!("kxn update {part} as {user} failed ({status})");
        }
    }
    Ok(())
}

/// The directory of the running binary, when this process cannot replace
/// files in it.
pub(crate) fn unwritable_install_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?.to_path_buf();
    let probe = dir.join(format!(".kxn-write-test-{}", std::process::id()));
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            None
        }
        Err(_) => Some(dir),
    }
}

/// The SHA-256 that `checksums.txt` lists for `asset` (`<hex>  <name>` lines).
fn expected_sha256(checksums: &str, asset: &str) -> Option<String> {
    checksums.lines().find_map(|line| {
        let mut it = line.split_whitespace();
        let (hash, name) = (it.next()?, it.next()?);
        (name.trim_start_matches('*') == asset && hash.len() == 64)
            .then(|| hash.to_ascii_lowercase())
    })
}

async fn fetch_latest_version() -> Result<String> {
    let client = crate::alerts::shared_client();
    let resp: serde_json::Value = client
        .get("https://api.github.com/repos/kexa-io/kxn/releases/latest")
        .header("User-Agent", "kxn-update")
        .send()
        .await
        .context("Failed to fetch latest release")?
        .json()
        .await
        .context("Failed to parse release info")?;

    let tag = resp["tag_name"]
        .as_str()
        .context("No tag_name in release response")?;

    Ok(tag.trim_start_matches('v').to_string())
}

async fn update_binary(version: &str, install: &InstallMethod) -> Result<()> {
    let exe = std::env::current_exe()?;
    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;

    let target = match (os, arch) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        _ => anyhow::bail!("Unsupported platform: {}-{}", os, arch),
    };

    if os == "windows" {
        anyhow::bail!(
            "Self-update is not supported on Windows: download kxn-{target}.zip from https://github.com/kexa-io/kxn/releases/tag/v{version}"
        );
    }
    let asset = format!("kxn-{}.tar.gz", target);
    let base = format!("https://github.com/kexa-io/kxn/releases/download/v{}", version);
    let url = format!("{}/{}", base, asset);

    println!("  Downloading {}...", url);

    let client = crate::alerts::shared_client();
    let resp = client
        .get(&url)
        .send()
        .await
        .context("Download failed")?
        .error_for_status()?;

    let bytes = resp.bytes().await.context("Failed to read download")?;

    // Never install a binary the release's checksums.txt does not vouch for.
    let checksums = client
        .get(format!("{}/checksums.txt", base))
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .context("Failed to download checksums.txt")?
        .text()
        .await
        .context("Failed to read checksums.txt")?;
    let expected = expected_sha256(&checksums, &asset)
        .with_context(|| format!("{} is not listed in checksums.txt", asset))?;
    let actual = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&bytes))
    };
    if actual != expected {
        anyhow::bail!(
            "Checksum mismatch for {}: expected {}, got {}. Nothing was installed.",
            asset,
            expected,
            actual
        );
    }
    println!("  Checksum verified (SHA-256)");

    // Extract tar.gz to temp dir
    let tmp_dir = std::env::temp_dir().join(format!("kxn-update-{}", std::process::id()));
    // Must not exist: never extract into a directory someone else prepared.
    std::fs::create_dir(&tmp_dir)
        .with_context(|| format!("Failed to create {}", tmp_dir.display()))?;

    let tar_path = tmp_dir.join("kxn.tar.gz");
    std::fs::write(&tar_path, &bytes)?;

    let status = std::process::Command::new("tar")
        .args(["-xzf", tar_path.to_str().unwrap()])
        .current_dir(&tmp_dir)
        .status()
        .context("Failed to extract tar.gz")?;

    if !status.success() {
        anyhow::bail!("tar extraction failed");
    }

    let new_binary = tmp_dir.join("kxn");
    if !new_binary.exists() {
        anyhow::bail!("Binary not found in downloaded archive");
    }

    // Replace binary (need to be careful on the current running process)
    println!("  Installing to {}...", exe.display());

    // Copied next to the running binary, then renamed over it: `kxn` is the
    // old or the new version at any moment, never missing or half-written.
    let staged = exe.with_file_name(format!(".kxn.new-{}", std::process::id()));
    let install_staged = || -> std::io::Result<()> {
        std::fs::copy(&new_binary, &staged)?;
        #[cfg(unix)]
        std::fs::set_permissions(&staged, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        std::fs::rename(&staged, &exe)
    };
    let installed = install_staged();
    std::fs::remove_dir_all(&tmp_dir).ok();
    if let Err(e) = installed {
        std::fs::remove_file(&staged).ok();
        anyhow::bail!("Failed to install new binary: {}", e);
    }
    println!("  ✓ Binary updated to v{}", version);
    if let InstallMethod::Cargo = install {
        println!("  Note: cargo may still show old version in ~/.cargo/.crates.toml");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_line_for_the_asset() {
        let sums = "aaaa  kxn-wasm.tar.gz\n\
            0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF  kxn-x86_64-unknown-linux-gnu.tar.gz\n";
        assert_eq!(
            expected_sha256(sums, "kxn-x86_64-unknown-linux-gnu.tar.gz").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(expected_sha256(sums, "kxn-aarch64-apple-darwin.tar.gz"), None);
        // A truncated hash is not accepted.
        assert_eq!(expected_sha256(sums, "kxn-wasm.tar.gz"), None);
    }

    #[test]
    fn binary_mode_marker_is_ignored() {
        let h = "f".repeat(64);
        let sums = format!("{h} *kxn-aarch64-apple-darwin.tar.gz\n");
        assert_eq!(expected_sha256(&sums, "kxn-aarch64-apple-darwin.tar.gz"), Some(h));
    }

    #[test]
    fn sudo_user_needs_a_plain_non_root_name() {
        assert_eq!(plain_login("patrick").as_deref(), Some("patrick"));
        assert_eq!(plain_login(" ci-runner.2 ").as_deref(), Some("ci-runner.2"));
        assert_eq!(plain_login("root"), None);
        assert_eq!(plain_login(""), None);
        assert_eq!(plain_login("-u"), None);
        assert_eq!(plain_login("bob; rm"), None);
    }
}
