//! Proxmox VE security configuration, read with `pvesh` on a node.
//!
//! The Terraform `bpg/proxmox` profile sees nodes, VMs and the version; it
//! cannot see the datacenter firewall, two-factor authentication, API token
//! privilege separation, which guests no backup job covers, or the node
//! certificates. `pvesh` answers all of them, as JSON, from the cluster
//! configuration every node shares (/etc/pve).
//!
//! Nothing secret is read: user and token lists, TFA entries (type and
//! description only, `pvesh get /access/tfa` never returns a TOTP secret),
//! ACLs, backup jobs, certificate dates.
//!
//! One object per node, or none: on a host without `pvesh`, or when it cannot
//! be run (it needs root, so a non-root SSH user needs `sudo -n`), the list is
//! empty and the rules are reported as not evaluated.

use chrono::Utc;
use serde_json::{json, Value};

/// Each section is one `pvesh get` call, as JSON on a single line, followed
/// by the readable marker when it exited 0.
pub(crate) const PROXMOX_COMMAND: &str = "p() { pvesh get \"$@\" --output-format json 2>/dev/null \
|| sudo -n pvesh get \"$@\" --output-format json 2>/dev/null; }; \
N=$(hostname 2>/dev/null); \
echo '###KXN_PVE_VERSION###'; { pveversion 2>/dev/null; } && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_FIREWALL###'; p /cluster/firewall/options && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_OPTIONS###'; p /cluster/options && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_USERS###'; p /access/users --full 1 && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_TFA###'; p /access/tfa && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_ACL###'; p /access/acl && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_BACKUP###'; p /cluster/backup && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_NOT_BACKED_UP###'; p /cluster/backup-info/not-backed-up && echo '###KXN_READABLE###' || true; \
echo '###KXN_PVE_CERTS###'; p /nodes/$N/certificates/info && echo '###KXN_READABLE###' || true";

const MARK_READABLE: &str = "###KXN_READABLE###";

/// Sections the object cannot be built without. `pvesh` either runs (as root
/// or through sudo) and answers all of them, or none.
const REQUIRED: [&str; 8] = [
    "###KXN_PVE_VERSION###",
    "###KXN_PVE_FIREWALL###",
    "###KXN_PVE_USERS###",
    "###KXN_PVE_TFA###",
    "###KXN_PVE_ACL###",
    "###KXN_PVE_BACKUP###",
    "###KXN_PVE_NOT_BACKED_UP###",
    "###KXN_PVE_CERTS###",
];

/// Body of each readable section, keyed by its marker.
fn sections(output: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    let mut current: Option<String> = None;
    let mut body = String::new();
    for line in output.lines() {
        let t = line.trim();
        if t == MARK_READABLE {
            if let Some(name) = current.take() {
                out.insert(name, std::mem::take(&mut body));
            }
            continue;
        }
        if t.starts_with("###KXN_") && t.ends_with("###") {
            current = Some(t.to_string());
            body.clear();
            continue;
        }
        if current.is_some() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out
}

fn as_bool(v: Option<&Value>, default: bool) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        Some(Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => default,
    }
}

fn as_i64(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

pub(crate) fn parse(output: &str) -> Vec<Value> {
    parse_at(output, Utc::now().timestamp())
}

/// Parse at a given time (seconds since the epoch): expiry checks need a now.
pub(crate) fn parse_at(output: &str, now: i64) -> Vec<Value> {
    let s = sections(output);
    if REQUIRED.iter().any(|k| !s.contains_key(*k)) {
        return vec![];
    }
    let json = |k: &str| -> Option<Value> { serde_json::from_str(s.get(k)?.trim()).ok() };
    let (
        Some(firewall),
        Some(users),
        Some(tfa),
        Some(acl),
        Some(backup),
        Some(not_backed_up),
        Some(certs),
    ) = (
        json("###KXN_PVE_FIREWALL###"),
        json("###KXN_PVE_USERS###"),
        json("###KXN_PVE_TFA###"),
        json("###KXN_PVE_ACL###"),
        json("###KXN_PVE_BACKUP###"),
        json("###KXN_PVE_NOT_BACKED_UP###"),
        json("###KXN_PVE_CERTS###"),
    )
    else {
        return vec![];
    };
    let empty = vec![];
    let arr = |v: &Value| -> Vec<Value> { v.as_array().cloned().unwrap_or_default() };

    // `pveversion`: "pve-manager/8.2.4/faa83925c9641325 (running kernel: ...)".
    let version_line = s["###KXN_PVE_VERSION###"]
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let version = version_line.split('/').nth(1).unwrap_or("").to_string();
    let major: i64 = version
        .split('.')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);

    // Users with at least one enabled second factor.
    let mut with_tfa = std::collections::HashSet::new();
    for u in arr(&tfa) {
        let entries = u.get("entries").and_then(Value::as_array).unwrap_or(&empty);
        if entries.iter().any(|e| as_bool(e.get("enable"), true)) {
            with_tfa.insert(str_of(&u, "userid").to_string());
        }
    }

    // Active accounts (enabled, not expired) without a second factor, and
    // API tokens: privilege separation off means the token holds every right
    // of its user; no expiry means it is never rotated.
    let mut users_without_tfa = vec![];
    let mut tokens_without_privsep = vec![];
    let mut tokens_without_expiry = vec![];
    let mut users_active = 0;
    for u in arr(&users) {
        let id = str_of(&u, "userid").to_string();
        let expire = as_i64(u.get("expire"));
        let active = as_bool(u.get("enable"), true) && (expire == 0 || expire > now);
        if active {
            users_active += 1;
            if !with_tfa.contains(&id) {
                users_without_tfa.push(json!(id));
            }
        }
        for t in u.get("tokens").and_then(Value::as_array).unwrap_or(&empty) {
            let tid = format!("{}!{}", id, str_of(t, "tokenid"));
            let texpire = as_i64(t.get("expire"));
            if texpire != 0 && texpire <= now {
                continue;
            }
            // Proxmox defaults privsep to 1 when it is not set.
            if !as_bool(t.get("privsep"), true) {
                tokens_without_privsep.push(json!(tid.clone()));
            }
            if texpire == 0 {
                tokens_without_expiry.push(json!(tid));
            }
        }
    }

    // Administrator on / (the whole datacenter) granted to an API token.
    let tokens_admin_on_root: Vec<Value> = arr(&acl)
        .iter()
        .filter(|a| {
            str_of(a, "path") == "/"
                && str_of(a, "roleid") == "Administrator"
                && str_of(a, "type") == "token"
        })
        .map(|a| json!(str_of(a, "ugid")))
        .collect();

    let jobs = arr(&backup);
    let backup_jobs_enabled = jobs
        .iter()
        .filter(|j| as_bool(j.get("enabled"), true))
        .count();
    let guests_not_backed_up: Vec<Value> = arr(&not_backed_up)
        .iter()
        .map(|g| json!(as_i64(g.get("vmid"))))
        .collect();

    // Days until the first node certificate expires; the self-signed CA
    // (pve-root-ca.pem, ten years) is left out, it is not served to clients.
    let certificate_min_days_left = arr(&certs)
        .iter()
        .filter(|c| str_of(c, "filename") != "pve-root-ca.pem")
        .filter_map(|c| {
            c.get("notafter")
                .map(|n| (as_i64(Some(n)) - now).div_euclid(86_400))
        })
        .min();

    // Datacenter migration: `type=insecure` sends guest memory unencrypted.
    let migration_insecure = json("###KXN_PVE_OPTIONS###")
        .and_then(|o| o.get("migration").cloned())
        .map(|m| match m {
            Value::String(s) => s.contains("type=insecure") || s == "insecure",
            other => str_of(&other, "type") == "insecure",
        })
        .unwrap_or(false);

    let mut obj = json!({
        "pve_version": version,
        "pve_major": major,
        "firewall_enabled": as_bool(firewall.get("enable"), false),
        // Unset, the datacenter input policy is DROP.
        "firewall_policy_in": firewall.get("policy_in").and_then(Value::as_str).unwrap_or("DROP"),
        "users_active": users_active,
        "root_tfa": with_tfa.contains("root@pam"),
        "users_without_tfa": users_without_tfa,
        "tokens_without_privsep": tokens_without_privsep,
        "tokens_without_expiry": tokens_without_expiry,
        "tokens_admin_on_root": tokens_admin_on_root,
        "backup_jobs_enabled": backup_jobs_enabled,
        "guests_not_backed_up": guests_not_backed_up,
        "migration_insecure": migration_insecure,
    });
    if let Some(days) = certificate_min_days_left {
        obj["certificate_min_days_left"] = json!(days);
    }
    vec![obj]
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_765_000_000; // 2025-12-06

    fn sample(users: &str, tfa: &str) -> String {
        format!(
            "Linux pve01 6.8.12 banner line\n\
###KXN_PVE_VERSION###\npve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.12-1-pve)\n###KXN_READABLE###\n\
###KXN_PVE_FIREWALL###\n{{\"enable\":1,\"policy_in\":\"ACCEPT\"}}\n###KXN_READABLE###\n\
###KXN_PVE_OPTIONS###\n{{\"migration\":{{\"type\":\"insecure\"}}}}\n###KXN_READABLE###\n\
###KXN_PVE_USERS###\n{users}\n###KXN_READABLE###\n\
###KXN_PVE_TFA###\n{tfa}\n###KXN_READABLE###\n\
###KXN_PVE_ACL###\n[{{\"path\":\"/\",\"roleid\":\"Administrator\",\"type\":\"token\",\"ugid\":\"ci@pve!deploy\"}},\
{{\"path\":\"/\",\"roleid\":\"Administrator\",\"type\":\"user\",\"ugid\":\"alice@pve\"}}]\n###KXN_READABLE###\n\
###KXN_PVE_BACKUP###\n[{{\"id\":\"backup-1\",\"enabled\":1}},{{\"id\":\"backup-2\",\"enabled\":0}}]\n###KXN_READABLE###\n\
###KXN_PVE_NOT_BACKED_UP###\n[{{\"vmid\":105,\"name\":\"test\",\"type\":\"qemu\"}}]\n###KXN_READABLE###\n\
###KXN_PVE_CERTS###\n[{{\"filename\":\"pve-root-ca.pem\",\"notafter\":{ca}}},{{\"filename\":\"pve-ssl.pem\",\"notafter\":{ssl}}}]\n###KXN_READABLE###\n",
            ca = NOW + 3000 * 86_400,
            ssl = NOW + 20 * 86_400 + 60,
        )
    }

    const USERS: &str = r#"[
        {"userid":"root@pam","enable":1,"expire":0},
        {"userid":"alice@pve","enable":1,"expire":0,"tokens":[
            {"tokenid":"old","privsep":1,"expire":1000},
            {"tokenid":"ro","privsep":1,"expire":1900000000}]},
        {"userid":"ci@pve","enable":1,"expire":0,"tokens":[{"tokenid":"deploy","privsep":0,"expire":0}]},
        {"userid":"bob@pve","enable":0,"expire":0},
        {"userid":"gone@pve","enable":1,"expire":1000}
    ]"#;
    const TFA: &str = r#"[{"userid":"root@pam","entries":[{"type":"totp","id":"x","description":"phone"}]},
        {"userid":"alice@pve","entries":[{"type":"totp","id":"y","enable":0}]}]"#;

    #[test]
    fn command_never_fails_and_reads_no_secret() {
        assert!(PROXMOX_COMMAND.contains("2>/dev/null"));
        assert!(PROXMOX_COMMAND.matches("|| true").count() >= REQUIRED.len());
        assert!(
            !PROXMOX_COMMAND.contains("/etc/pve/priv"),
            "TOTP secrets live there"
        );
        for marker in REQUIRED {
            assert!(PROXMOX_COMMAND.contains(marker), "{marker}");
        }
    }

    #[test]
    fn parses_a_node() {
        let objs = parse_at(&sample(USERS, TFA), NOW);
        assert_eq!(objs.len(), 1);
        let o = &objs[0];
        assert_eq!(o["pve_version"], "8.2.4");
        assert_eq!(o["pve_major"], 8);
        assert_eq!(o["firewall_enabled"], true);
        assert_eq!(o["firewall_policy_in"], "ACCEPT");
        assert_eq!(o["migration_insecure"], true);
        assert_eq!(o["root_tfa"], true);
        // Disabled (bob) and expired (gone) accounts do not count; alice's
        // only factor is disabled.
        assert_eq!(o["users_active"], 3);
        assert_eq!(o["users_without_tfa"], json!(["alice@pve", "ci@pve"]));
        // An expired token is ignored; privsep defaults to on.
        assert_eq!(o["tokens_without_privsep"], json!(["ci@pve!deploy"]));
        assert_eq!(o["tokens_without_expiry"], json!(["ci@pve!deploy"]));
        assert_eq!(o["tokens_admin_on_root"], json!(["ci@pve!deploy"]));
        assert_eq!(o["backup_jobs_enabled"], 1);
        assert_eq!(o["guests_not_backed_up"], json!([105]));
        // The root CA is not counted: the served certificate expires first.
        assert_eq!(o["certificate_min_days_left"], 20);
    }

    #[test]
    fn defaults_of_an_untouched_datacenter() {
        let out = sample(USERS, TFA)
            .replace("{\"enable\":1,\"policy_in\":\"ACCEPT\"}", "{}")
            .replace("{\"migration\":{\"type\":\"insecure\"}}", "{}");
        let o = &parse_at(&out, NOW)[0];
        assert_eq!(o["firewall_enabled"], false);
        assert_eq!(o["firewall_policy_in"], "DROP");
        assert_eq!(o["migration_insecure"], false);
    }

    #[test]
    fn migration_as_a_property_string() {
        let out = sample(USERS, TFA).replace(
            "{\"migration\":{\"type\":\"insecure\"}}",
            "{\"migration\":\"type=insecure,network=10.0.0.0/24\"}",
        );
        assert_eq!(parse_at(&out, NOW)[0]["migration_insecure"], true);
    }

    #[test]
    fn nothing_without_pvesh() {
        // Not a Proxmox host: no section is readable.
        let out = "###KXN_PVE_VERSION###\n###KXN_PVE_FIREWALL###\n###KXN_PVE_USERS###\n";
        assert!(parse_at(out, NOW).is_empty());
        // pvesh present but not allowed (no root, no sudo): no partial object.
        let partial =
            sample(USERS, TFA).replacen("[{\"userid\":\"root@pam\",\"entries\"", "garbage", 1);
        assert!(parse_at(&partial, NOW).is_empty());
        let unreadable = sample(USERS, TFA)
            .replace("###KXN_PVE_ACL###\n[", "###KXN_PVE_ACL###\nx[")
            .replace(
                "}]\n###KXN_READABLE###\n###KXN_PVE_BACKUP###",
                "}]\n###KXN_PVE_BACKUP###",
            );
        assert!(parse_at(&unreadable, NOW).is_empty());
    }
}
