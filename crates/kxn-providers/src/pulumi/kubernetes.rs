//! Pulumi Kubernetes resources → the `pods` and `deployments` objects of the
//! Kubernetes rule packs.
//!
//! A workload's pod template is read as the pod it will start, in the shape
//! the live provider gives a running pod (`native/kubernetes.rs`,
//! `gather_pods`): same field names, same defaults for unset booleans. What
//! only a running pod has — its phase, node, restart count — is unknown.

use serde_json::{json, Value};

use super::record::{self, In, Record};
use super::{Ctx, Resource};

pub(crate) const SUPPORTED: &[(&str, &[&str])] = &[
    ("kubernetes:core/v1:Pod", &["pods"]),
    ("kubernetes:apps/v1:Deployment", &["pods", "deployments"]),
    ("kubernetes:apps/v1:StatefulSet, DaemonSet, ReplicaSet", &["pods"]),
    ("kubernetes:batch/v1:Job, CronJob", &["pods"]),
];

type Records = Vec<(&'static str, Value)>;

pub(crate) fn map(res: &Resource, _ctx: &Ctx) -> Option<Records> {
    let template = match res.key.as_str() {
        "kubernetes:core:Pod" => "",
        "kubernetes:apps:Deployment" | "kubernetes:apps:StatefulSet" | "kubernetes:apps:DaemonSet"
        | "kubernetes:apps:ReplicaSet" | "kubernetes:batch:Job" => "spec.template",
        "kubernetes:batch:CronJob" => "spec.jobTemplate.spec.template",
        _ => return None,
    };
    let mut out = vec![("pods", pod(res, template))];
    if res.key == "kubernetes:apps:Deployment" {
        out.push(("deployments", deployment(res)));
    }
    Some(out)
}

fn at<'a>(res: &'a Resource, base: &str, path: &str) -> In<'a> {
    if base.is_empty() {
        res.input(path)
    } else {
        res.input(&format!("{base}.{path}"))
    }
}

/// `metadata.name` / `metadata.namespace` of the resource itself.
fn identity(rec: &mut Record, res: &Resource) {
    rec.name_input(res.input("metadata.name"));
    // Unset, the namespace comes from the provider or the kubeconfig context.
    match res.input("metadata.namespace") {
        In::Known(v) => rec.set("namespace", v.clone()),
        _ => rec.unknown("namespace"),
    };
}

fn opt(v: In) -> Value {
    v.known().cloned().unwrap_or(Value::Null)
}

fn flag(v: In, default: bool) -> Value {
    Value::Bool(v.bool().unwrap_or(default))
}

fn pod(res: &Resource, template: &str) -> Value {
    let spec = if template.is_empty() { "spec".to_string() } else { format!("{template}.spec") };
    let mut rec = Record::new(res);
    identity(&mut rec, res);
    rec.set("labels", opt(at(res, template, "metadata.labels")));

    let mut containers = Vec::new();
    let mut containers_unknown = false;
    // Element by element: an image taken from another resource's output
    // leaves the security settings readable.
    match record::raw(&res.inputs, &format!("{spec}.containers")) {
        Some(Value::Array(list)) => {
            for (i, c) in list.iter().enumerate() {
                let sc = record::input(c, "securityContext");
                let sc_v = sc.known().cloned().unwrap_or(Value::Null);
                if sc.is_unknown() {
                    rec.unknown(&format!("containers.{i}.securityContext"));
                }
                if record::input(c, "resources").is_unknown() {
                    rec.unknown(&format!("containers.{i}.resources"));
                }
                let s = |k: &str| record::input(&sc_v, k);
                containers.push(json!({
                    "name": opt(record::input(c, "name")),
                    "image": opt(record::input(c, "image")),
                    "resources": opt(record::input(c, "resources")),
                    "ports": opt(record::input(c, "ports")),
                    "securityContext": sc_v,
                    "privileged": flag(s("privileged"), false),
                    "runAsNonRoot": opt(s("runAsNonRoot")),
                    "runAsUser": opt(s("runAsUser")),
                    "readOnlyRootFilesystem": flag(s("readOnlyRootFilesystem"), false),
                    "allowPrivilegeEscalation": flag(s("allowPrivilegeEscalation"), true),
                    "capabilities": opt(s("capabilities")),
                    "livenessProbe": !record::input(c, "livenessProbe").is_absent(),
                    "readinessProbe": !record::input(c, "readinessProbe").is_absent(),
                }));
            }
        }
        Some(Value::String(u)) if u == record::UNKNOWN => containers_unknown = true,
        _ => {}
    }
    if containers_unknown {
        rec.unknown("containers");
    } else {
        rec.set("containers", Value::Array(containers));
    }

    let init: Vec<Value> = record::raw(&res.inputs, &format!("{spec}.initContainers"))
        .and_then(|v| v.as_array())
        .map(|l| {
            l.iter()
                .map(|c| json!({
                    "name": opt(record::input(c, "name")),
                    "image": opt(record::input(c, "image")),
                    "privileged": flag(record::input(c, "securityContext.privileged"), false),
                }))
                .collect()
        })
        .unwrap_or_default();
    rec.set("initContainers", init);

    let p = |k: &str| res.input(&format!("{spec}.{k}"));
    // Unset, the API server assigns the namespace's `default` account.
    match p("serviceAccountName") {
        In::Known(v) => rec.set("serviceAccountName", v.clone()),
        In::Absent => rec.default("serviceAccountName", "default", "not set: the pod runs as the namespace's default service account"),
        In::Unknown => rec.unknown("serviceAccountName"),
    };
    rec.set("automountServiceAccountToken", opt(p("automountServiceAccountToken")));
    for (k, input) in [("hostNetwork", "hostNetwork"), ("hostPID", "hostPID"), ("hostIPC", "hostIPC")] {
        match p(input) {
            In::Unknown => rec.unknown(k),
            v => rec.set(k, flag(v, false)),
        };
    }
    let sc = p("securityContext");
    if sc.is_unknown() {
        rec.unknown("securityContext").unknown("runAsNonRoot").unknown("runAsUser");
    } else {
        let sc_v = opt(sc);
        rec.set("runAsNonRoot", opt(record::input(&sc_v, "runAsNonRoot")));
        rec.set("runAsUser", opt(record::input(&sc_v, "runAsUser")));
        rec.set("fsGroup", opt(record::input(&sc_v, "fsGroup")));
        rec.set("securityContext", sc_v);
    }
    match p("volumes") {
        In::Unknown => rec.unknown("volumes"),
        v => rec.set("volumes", opt(v)),
    };
    // Only a running pod has these.
    for k in ["phase", "node", "restart_count", "start_time", "conditions"] {
        rec.unknown(k);
    }
    rec.finish()
}

fn deployment(res: &Resource) -> Value {
    let mut rec = Record::new(res);
    identity(&mut rec, res);
    rec.int_input("replicas", res.input("spec.replicas"), Some((1, "Kubernetes default: 1 replica")));
    match res.input("spec.strategy.type") {
        In::Known(v) => rec.set("strategy", v.clone()),
        In::Absent => rec.default("strategy", "RollingUpdate", "Kubernetes default"),
        In::Unknown => rec.unknown("strategy"),
    };
    for k in ["ready_replicas", "available_replicas", "unavailable_replicas", "conditions"] {
        rec.unknown(k);
    }
    rec.finish()
}
