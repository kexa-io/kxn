//! Pulumi Azure Native resources → the objects of `azure-cis.toml`.
//!
//! Azure Native is generated from the ARM API: its inputs are the resource's
//! ARM `properties`, flattened to the top level (and a few renamed). The
//! records are built by rebuilding the ARM document and handing it to the
//! same functions the live Azure provider uses ([`azure_cis::storage_row`],
//! [`azure_arm::normalize_for_rules`]), so a storage account or an NSG reads
//! the same before and after deployment.
//!
//! [`azure_cis::storage_row`]: crate::native::azure_cis::storage_row
//! [`azure_arm::normalize_for_rules`]: crate::azure_arm::normalize_for_rules

use serde_json::{json, Map, Value};

use super::record::{self, In, Record, COMPUTED};
use super::{Ctx, Resource};

pub(crate) const SUPPORTED: &[(&str, &[&str])] = &[
    ("azure-native:storage:StorageAccount (+ BlobServiceProperties, FileServiceProperties, network:PrivateEndpoint)", &["storage_account"]),
    ("azure-native:network:NetworkSecurityGroup (+ SecurityRule)", &["nsg"]),
];

const ACCOUNTS: &[&str] = &["azure-native:storage:StorageAccount"];
const BLOB: &[&str] = &["azure-native:storage:BlobServiceProperties"];
const FILE: &[&str] = &["azure-native:storage:FileServiceProperties"];
const ENDPOINTS: &[&str] = &["azure-native:network:PrivateEndpoint"];
const NSGS: &[&str] = &["azure-native:network:NetworkSecurityGroup"];
const RULES: &[&str] = &["azure-native:network:SecurityRule"];

type Records = Vec<(&'static str, Value)>;

pub(crate) fn map(res: &Resource, ctx: &Ctx) -> Option<Records> {
    let k = res.key.as_str();
    Some(match k {
        _ if ACCOUNTS.contains(&k) => vec![("storage_account", storage_account(res, ctx))],
        _ if BLOB.contains(&k) || FILE.contains(&k) || RULES.contains(&k) || ENDPOINTS.contains(&k) => vec![],
        _ if NSGS.contains(&k) => vec![("nsg", nsg(res, ctx))],
        _ => return None,
    })
}

fn account_ident(r: &Resource) -> Vec<String> {
    ["accountName", "name", "id"].iter().filter_map(|k| r.input(k).str().map(String::from)).collect()
}

/// Copy `input` into the ARM `properties` under `arm` when known; return
/// whether it was unknown.
fn copy(props: &mut Map<String, Value>, res: &Resource, input: &str, arm: &str) -> bool {
    match res.input(input) {
        In::Known(v) => {
            props.insert(arm.into(), v.clone());
            false
        }
        In::Unknown => true,
        In::Absent => false,
    }
}

fn storage_account(res: &Resource, ctx: &Ctx) -> Value {
    let mut unknown: Vec<String> = Vec::new();
    let mut defaults: Vec<(String, &str)> = Vec::new();
    let mut props = Map::new();

    // Same meaning, same name in ARM.
    for k in ["allowBlobPublicAccess", "allowSharedKeyAccess", "minimumTlsVersion", "publicNetworkAccess",
              "allowCrossTenantReplication", "defaultToOAuthAuthentication", "keyPolicy"] {
        if copy(&mut props, res, k, k) {
            unknown.push(match k {
                "publicNetworkAccess" => "public_network_access".into(),
                "keyPolicy" => "key_rotation_reminder".into(),
                _ => format!("properties.{k}"),
            });
        }
    }
    // Renamed by Azure Native.
    if copy(&mut props, res, "enableHttpsTrafficOnly", "supportsHttpsTrafficOnly") {
        unknown.push("properties.supportsHttpsTrafficOnly".into());
    }
    match record::raw(&res.inputs, "networkRuleSet").map(|v| (v, v.as_object())) {
        Some((_, Some(n))) => {
            let mut acls = n.clone();
            for k in ["defaultAction", "bypass"] {
                if record::input(&res.inputs, &format!("networkRuleSet.{k}")).is_unknown() {
                    acls.remove(k);
                    unknown.push(if k == "bypass" { "trusted_services_bypass".into() } else { "properties.networkAcls.defaultAction".into() });
                }
            }
            if record::input(&res.inputs, "networkRuleSet.bypass").is_absent() {
                acls.insert("bypass".into(), Value::String("AzureServices".into()));
                defaults.push(("trusted_services_bypass".into(), "network rules without `bypass`: ARM defaults to AzureServices"));
            }
            props.insert("networkAcls".into(), Value::Object(acls));
        }
        Some((_, None)) => {
            unknown.extend(["properties.networkAcls.defaultAction".into(), "trusted_services_bypass".into()]);
        }
        None => {
            props.insert("networkAcls".into(), json!({ "bypass": "AzureServices", "defaultAction": "Allow" }));
            defaults.push(("properties.networkAcls.defaultAction".into(), "no network rules: ARM allows every network"));
            defaults.push(("trusted_services_bypass".into(), "no network rules: ARM defaults bypass to AzureServices"));
        }
    }
    match res.input("encryption.requireInfrastructureEncryption") {
        In::Known(v) => {
            props.insert("encryption".into(), json!({ "requireInfrastructureEncryption": v }));
        }
        In::Unknown => unknown.push("properties.encryption.requireInfrastructureEncryption".into()),
        In::Absent => {
            props.insert("encryption".into(), json!({ "requireInfrastructureEncryption": false }));
            defaults.push(("properties.encryption.requireInfrastructureEncryption".into(), "ARM default: single encryption layer"));
        }
    }
    // Values ARM reports for a new account when the request leaves them out.
    for (arm, value, why) in [
        ("supportsHttpsTrafficOnly", json!(true), "ARM default (API 2019-04-01 and later): HTTPS only"),
        ("allowSharedKeyAccess", json!(true), "ARM default: shared key access allowed"),
        ("defaultToOAuthAuthentication", json!(false), "ARM default: shared key is the default authorization"),
    ] {
        let field = format!("properties.{arm}");
        if !props.contains_key(arm) && !unknown.contains(&field) {
            props.insert(arm.into(), value);
            defaults.push((field, why));
        }
    }
    // The defaults of these changed across API versions (and the program's
    // Azure Native version picks one): unknown when not set.
    for arm in ["allowBlobPublicAccess", "minimumTlsVersion", "allowCrossTenantReplication"] {
        if !props.contains_key(arm) {
            unknown.push(format!("properties.{arm}"));
        }
    }

    let sku = match res.input("sku.name") {
        In::Known(v) => v.clone(),
        In::Unknown => {
            unknown.push("geo_redundant".into());
            Value::Null
        }
        In::Absent => Value::Null,
    };
    let kind = res.input("kind").known().cloned().unwrap_or(Value::String("StorageV2".into()));
    let arm = json!({
        "id": COMPUTED,
        "name": res.input("accountName").str().map(String::from).map(Value::String).unwrap_or(Value::Null),
        "type": "microsoft.storage/storageaccounts",
        "kind": kind,
        "location": res.input("location").known().cloned().unwrap_or(Value::Null),
        "sku": { "name": sku },
        "properties": Value::Object(props),
    });

    // The blob and file services: their resources, else ARM's defaults (no
    // soft delete, no versioning for an account created through the API).
    let (blob, blob_unresolved) = ctx.children(res, BLOB, "accountName", ACCOUNTS, account_ident);
    let (file, file_unresolved) = ctx.children(res, FILE, "accountName", ACCOUNTS, account_ident);
    let blob_doc = blob.last().map(|b| json!({ "properties": b.inputs }));
    let file_doc = file.last().map(|f| json!({ "properties": f.inputs }));
    let empty = json!({ "properties": {} });
    let mut row = crate::native::azure_cis::storage_row(
        &arm,
        Some(blob_doc.as_ref().unwrap_or(&empty)),
        Some(file_doc.as_ref().unwrap_or(&empty)),
        &chrono::Utc::now(),
    );

    let mut rec = Record::new(res);
    if let Value::Object(m) = &mut row {
        for (k, v) in std::mem::take(m) {
            rec.set(&k, v);
        }
    }
    rec.name_input(res.input("accountName"));
    for (field, why) in defaults {
        if !record::input(&row, &field).is_absent() {
            rec.note_default(&field, why);
        }
    }
    // (inputs read, record fields they feed) per service; the service's own
    // account or resource group name being unknown changes nothing.
    let services = [
        (blob.is_empty(), blob_unresolved, blob.last(),
         &["deleteRetentionPolicy", "containerDeleteRetentionPolicy", "isVersioningEnabled"][..],
         &["blob_soft_delete", "container_soft_delete", "blob_versioning"][..]),
        (file.is_empty(), file_unresolved, file.last(),
         &["shareDeleteRetentionPolicy", "protocolSettings"][..],
         &["file_soft_delete", "smb_versions", "smb_channel_encryption"][..]),
    ];
    for (none, unresolved, child, inputs, fields) in services {
        let unknown_input = child.is_some_and(|c| inputs.iter().any(|k| c.input(k).is_unknown()));
        if (none && unresolved) || unknown_input {
            for f in fields {
                rec.unknown(f);
            }
        }
    }
    // Share soft delete is on by default for new accounts; the API answer
    // for an account without a file service resource is not settled.
    if file.is_empty() {
        rec.unknown("file_soft_delete");
    }
    if blob.is_empty() && !blob_unresolved {
        for f in ["blob_soft_delete", "container_soft_delete", "blob_versioning"] {
            rec.note_default(f, "no BlobServiceProperties: ARM creates the blob service without soft delete or versioning");
        }
    }
    // Access keys are created at deployment.
    rec.unknown("key_age_days");
    // Private endpoints are resources of their own.
    let (endpoints, ep_unresolved) = endpoints_of(res, ctx);
    if ep_unresolved {
        rec.unknown("private_endpoints");
    } else {
        rec.set("private_endpoints", endpoints as u64);
    }
    for u in unknown {
        rec.unknown(&u);
    }
    rec.finish()
}

/// Private endpoints of the program aimed at this account.
fn endpoints_of(res: &Resource, ctx: &Ctx) -> (usize, bool) {
    let mut count = 0;
    let mut unresolved = false;
    for ep in ctx.of_type(ENDPOINTS) {
        if ep.depends_on("privateLinkServiceConnections", res) {
            count += 1;
        } else if ep.input("privateLinkServiceConnections").is_unknown()
            && !ep.deps.get("privateLinkServiceConnections").is_some_and(|d| !d.is_empty())
        {
            unresolved = true;
        }
    }
    (count, unresolved)
}

/// An Azure Native security rule (flat) as ARM writes it (`properties`).
fn arm_rule(rule: &Value) -> Value {
    let mut props = rule.clone();
    let name = props.as_object_mut().and_then(|m| m.remove("name")).unwrap_or(Value::Null);
    json!({ "name": name, "properties": props })
}

fn nsg(res: &Resource, ctx: &Ctx) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut unknown = false;
    match record::raw(&res.inputs, "securityRules") {
        Some(Value::Array(list)) => rules.extend(list.iter().map(arm_rule)),
        Some(Value::String(u)) if u == record::UNKNOWN => unknown = true,
        _ => {}
    }
    let nsg_ident = |r: &Resource| ["networkSecurityGroupName", "name", "id"].iter().filter_map(|k| r.input(k).str().map(String::from)).collect();
    let (children, unresolved) = ctx.children(res, RULES, "networkSecurityGroupName", NSGS, nsg_ident);
    rules.extend(children.iter().map(|c| arm_rule(&c.inputs)));
    // Only the fields the exposure reads count; a rule's resource group or
    // NSG name being unknown changes nothing.
    let exposure_unknown = |r: &Value| {
        ["access", "direction", "protocol", "sourceAddressPrefix", "sourceAddressPrefixes", "destinationPortRange", "destinationPortRanges"]
            .iter()
            .any(|k| record::input(&r["properties"], k).is_unknown())
    };
    unknown |= unresolved || rules.iter().any(exposure_unknown);

    let mut arm = json!({
        "id": COMPUTED,
        "name": res.input("networkSecurityGroupName").str(),
        "type": "microsoft.network/networksecuritygroups",
        "location": res.input("location").known().cloned().unwrap_or(Value::Null),
        "properties": { "securityRules": rules },
    });
    crate::azure_arm::normalize_for_rules(&mut arm);

    let mut rec = Record::new(res);
    if let Value::Object(m) = arm {
        for (k, v) in m {
            rec.set(&k, v);
        }
    }
    rec.name_input(res.input("networkSecurityGroupName"));
    if unknown {
        for f in ["rdp_from_internet", "ssh_from_internet", "udp_from_internet", "http_from_internet"] {
            rec.unknown(f);
        }
    }
    rec.finish()
}
