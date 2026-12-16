//! Pulumi Google Cloud resources → the objects of `gcp-cis.toml` and
//! `gcp-best-practices.toml`.
//!
//! The Pulumi GCP provider is generated from Terraform's; its inputs are
//! turned back into the Google API's JSON and handed to the live provider's
//! normalizers, so the records match what `gcp://` reports for the deployed
//! resource.

use serde_json::{json, Value};

use super::record::{In, Record};
use super::{Ctx, Resource};

pub(crate) const SUPPORTED: &[(&str, &[&str])] = &[
    ("gcp:storage:Bucket", &["storage_bucket"]),
    ("gcp:compute:Firewall", &["compute_firewall"]),
];

type Records = Vec<(&'static str, Value)>;

pub(crate) fn map(res: &Resource, _ctx: &Ctx) -> Option<Records> {
    Some(match res.key.as_str() {
        "gcp:storage:Bucket" => vec![("storage_bucket", bucket(res))],
        "gcp:compute:Firewall" => vec![("compute_firewall", firewall(res))],
        _ => return None,
    })
}

/// Merge a normalized API record into a Pulumi record.
fn into_record(res: &Resource, normalized: Value) -> Record {
    let mut rec = Record::new(res);
    if let Value::Object(m) = normalized {
        for (k, v) in m {
            rec.set(&k, v);
        }
    }
    rec
}

fn bucket(res: &Resource) -> Value {
    let mut unknown = Vec::new();
    let mut flag = |input: &str, field: &'static str| -> Value {
        match res.input(input) {
            In::Known(v) => v.clone(),
            In::Unknown => {
                unknown.push(field);
                Value::Null
            }
            In::Absent => Value::Null,
        }
    };
    let ubla = flag("uniformBucketLevelAccess", "uniform_bucket_level_access");
    let pap = flag("publicAccessPrevention", "public_access_prevention");
    let versioning = flag("versioning.enabled", "versioning_enabled");
    let mut iam = json!({ "uniformBucketLevelAccess": { "enabled": ubla } });
    // Unset, the bucket follows the organization policy, which the API
    // reports as "inherited".
    let pap_default = pap.is_null() && !unknown.contains(&"public_access_prevention");
    iam["publicAccessPrevention"] = if pap.is_null() { Value::String("inherited".into()) } else { pap };
    let api = json!({
        "name": res.input("name").known(),
        "location": res.input("location").known(),
        "storageClass": res.input("storageClass").known().cloned().unwrap_or(Value::String("STANDARD".into())),
        "iamConfiguration": iam,
        "versioning": { "enabled": versioning },
    });
    let mut rec = into_record(res, crate::native::gcp::normalize_bucket(&api));
    rec.name_input(res.input("name"));
    if pap_default {
        rec.note_default("public_access_prevention", "not set: the API reports \"inherited\" (from the organization policy)");
    }
    if res.input("uniformBucketLevelAccess").is_absent() {
        rec.note_default("uniform_bucket_level_access", "provider default: fine-grained ACLs");
    }
    if res.input("versioning.enabled").is_absent() {
        rec.note_default("versioning_enabled", "not set: object versioning is off");
    }
    for f in unknown {
        rec.unknown(f);
    }
    rec.finish()
}

fn firewall(res: &Resource) -> Value {
    let mut unknown: Vec<&str> = Vec::new();
    let direction = match res.input("direction") {
        In::Known(v) => v.clone(),
        In::Unknown => {
            unknown.push("direction");
            Value::Null
        }
        In::Absent => Value::String("INGRESS".into()),
    };
    let ingress = direction.as_str() == Some("INGRESS");
    // An ingress rule with no source at all applies to every source, and the
    // API stores it as 0.0.0.0/0.
    let mut everywhere = false;
    let source_ranges = match res.input("sourceRanges") {
        In::Known(v) => Some(v.clone()),
        In::Unknown => {
            unknown.push("source_ranges");
            None
        }
        In::Absent => {
            let other_source = ["sourceTags", "sourceServiceAccounts"].iter().any(|k| !res.input(k).is_absent());
            match (ingress, other_source) {
                (true, false) => {
                    everywhere = true;
                    Some(json!(["0.0.0.0/0"]))
                }
                _ => None,
            }
        }
    };
    let allowed: Vec<Value> = match res.input("allows") {
        In::Known(Value::Array(list)) => list
            .iter()
            .map(|a| json!({ "IPProtocol": a.get("protocol"), "ports": a.get("ports") }))
            .map(|mut a| {
                if let Some(m) = a.as_object_mut().filter(|m| m.get("ports").is_some_and(|p| p.is_null())) {
                    m.remove("ports");
                }
                a
            })
            .collect(),
        In::Unknown => {
            unknown.extend(["allowed_ports", "allows_all_ports", "allow"]);
            Vec::new()
        }
        _ => Vec::new(),
    };
    let mut api = json!({
        "name": res.input("name").known(),
        "network": res.input("network").known(),
        "direction": direction,
        "priority": res.input("priority").known().cloned().unwrap_or(json!(1000)),
        "disabled": res.input("disabled").bool().unwrap_or(false),
        "allowed": allowed,
    });
    if let Some(r) = source_ranges {
        api["sourceRanges"] = r;
    }
    if res.input("disabled").is_unknown() {
        unknown.push("disabled");
    }
    let mut rec = into_record(res, crate::native::gcp::normalize_firewall(&api));
    rec.name_input(res.input("name"));
    if res.input("direction").is_absent() {
        rec.note_default("direction", "provider default: INGRESS");
    }
    if everywhere {
        rec.note_default("source_ranges", "no source range, tag or service account: GCP applies the rule to 0.0.0.0/0");
    }
    for f in unknown {
        rec.unknown(f);
    }
    rec.finish()
}
