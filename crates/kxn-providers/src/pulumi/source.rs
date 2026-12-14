//! The three ways resources come in: `pulumi preview --json`, `pulumi stack
//! export`, and a Pulumi YAML program read directly.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use yaml_rust2::{Yaml, YamlLoader};

use super::record::UNKNOWN;
use super::{Program, Resource, SourceKind};
use crate::error::ProviderError;

/// A JSON file: preview output or stack export, told apart by their shape.
pub fn read_json_file(path: &Path) -> Result<Program, ProviderError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ProviderError::InvalidConfig(format!("{}: {e}", path.display())))?;
    let json: Value = serde_json::from_str(&text).map_err(|e| {
        ProviderError::InvalidConfig(format!("{}: not JSON ({e}); expected `pulumi preview --json` output or `pulumi stack export`", path.display()))
    })?;
    parse_json(&json).map_err(|e| ProviderError::InvalidConfig(format!("{}: {e}", path.display())))
}

pub fn parse_json(json: &Value) -> Result<Program, String> {
    if json.get("steps").is_some() {
        Ok(Program { kind: SourceKind::Preview, resources: preview(json), notes: Vec::new() })
    } else if json.pointer("/deployment/resources").is_some() || json.get("deployment").is_some() {
        Ok(Program { kind: SourceKind::StackExport, resources: stack_export(json), notes: Vec::new() })
    } else {
        Err("neither `pulumi preview --json` output (no `steps`) nor `pulumi stack export` (no `deployment`)".into())
    }
}

/// Resources a preview would leave in the stack, in program order.
pub fn preview(json: &Value) -> Vec<Resource> {
    let mut order: Vec<String> = Vec::new();
    let mut by_urn: HashMap<String, Resource> = HashMap::new();
    for step in json.get("steps").and_then(|s| s.as_array()).into_iter().flatten() {
        let op = step.get("op").and_then(|o| o.as_str()).unwrap_or_default();
        // Removed resources, and `read` steps: resources the program only
        // looks up (`Bucket.get(...)`), which it does not create.
        if matches!(op, "delete" | "delete-replaced" | "discard" | "discard-replaced" | "read" | "read-replacement" | "remove-pending-replace") {
            continue;
        }
        let Some(state) = step.get("newState") else { continue };
        let Some(res) = state_resource(state) else { continue };
        if !by_urn.contains_key(&res.urn) {
            order.push(res.urn.clone());
        }
        by_urn.insert(res.urn.clone(), res);
    }
    order.into_iter().filter_map(|u| by_urn.remove(&u)).collect()
}

/// A deployed stack's resources; the outputs carry what the cloud decided,
/// so they are read over the inputs.
pub fn stack_export(json: &Value) -> Vec<Resource> {
    json.pointer("/deployment/resources")
        .and_then(|r| r.as_array())
        .into_iter()
        .flatten()
        .filter(|r| !r.get("delete").and_then(|d| d.as_bool()).unwrap_or(false))
        .filter(|r| !r.get("external").and_then(|d| d.as_bool()).unwrap_or(false))
        .filter_map(|r| {
            let mut merged = r.get("inputs").cloned().unwrap_or(Value::Object(Map::new()));
            if let (Value::Object(m), Some(Value::Object(out))) = (&mut merged, r.get("outputs")) {
                for (k, v) in out {
                    m.insert(k.clone(), v.clone());
                }
            }
            let mut state = r.clone();
            state["inputs"] = merged;
            state_resource(&state)
        })
        .collect()
}

fn state_resource(state: &Value) -> Option<Resource> {
    let urn = state.get("urn")?.as_str()?;
    let ty = state.get("type")?.as_str()?;
    let inputs = state.get("inputs").cloned().unwrap_or(Value::Object(Map::new()));
    let mut res = Resource::new(urn, ty, &inputs);
    if let Some(Value::Object(deps)) = state.get("propertyDependencies") {
        for (k, v) in deps {
            let urns: Vec<String> = v.as_array().into_iter().flatten().filter_map(|u| u.as_str().map(String::from)).collect();
            res.deps.insert(k.clone(), urns);
        }
    }
    res.parent = state.get("parent").and_then(|p| p.as_str()).map(String::from);
    res.source = source_position(state);
    Some(res)
}

/// `project:///index.ts#12,5` → `index.ts:12`. Positions outside the project
/// (the language host's own code, which is all a YAML program reports) are
/// not the program's and are skipped.
fn source_position(state: &Value) -> Option<String> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(s) = state.get("sourcePosition").and_then(|s| s.as_str()) {
        candidates.push(s);
    }
    for frame in state.get("stackTrace").and_then(|s| s.as_array()).into_iter().flatten() {
        if let Some(s) = frame.get("sourcePosition").and_then(|s| s.as_str()) {
            candidates.push(s);
        }
    }
    candidates.into_iter().find_map(|s| {
        let rest = s.strip_prefix("project:///")?;
        if rest.starts_with("../") || rest.contains("/node_modules/") || rest.starts_with("node_modules/") || rest.contains("site-packages/") {
            return None;
        }
        let (file, pos) = rest.split_once('#').unwrap_or((rest, ""));
        let line = pos.split(',').next().unwrap_or_default();
        Some(if line.is_empty() { file.to_string() } else { format!("{file}:{line}") })
    })
}

/// `Pulumi.yaml` (or `.yml`) of a project directory.
pub fn project_file(dir: &Path) -> Option<PathBuf> {
    ["Pulumi.yaml", "Pulumi.yml"].iter().map(|n| dir.join(n)).find(|p| p.is_file())
}

fn load_yaml(path: &Path) -> Result<Yaml, ProviderError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ProviderError::InvalidConfig(format!("{}: {e}", path.display())))?;
    YamlLoader::load_from_str(&text)
        .map_err(|e| ProviderError::InvalidConfig(format!("{}: invalid YAML: {e}", path.display())))?
        .into_iter()
        .next()
        .ok_or_else(|| ProviderError::InvalidConfig(format!("{}: empty file", path.display())))
}

/// The project's runtime name (`yaml`, `nodejs`, `python`, `go`, `dotnet`, `java`).
pub fn project_runtime(project: &Path) -> String {
    let Ok(doc) = load_yaml(project) else { return String::new() };
    match &doc["runtime"] {
        Yaml::String(s) => s.clone(),
        other => other["name"].as_str().unwrap_or_default().to_string(),
    }
}

pub fn project_name(project: &Path) -> Option<String> {
    load_yaml(project).ok()?["name"].as_str().map(String::from)
}

pub(crate) fn yaml_to_json(y: &Yaml) -> Value {
    match y {
        Yaml::Real(s) => s.parse::<f64>().ok().and_then(serde_json::Number::from_f64).map(Value::Number).unwrap_or(Value::String(s.clone())),
        Yaml::Integer(i) => Value::from(*i),
        Yaml::String(s) => Value::String(s.clone()),
        Yaml::Boolean(b) => Value::Bool(*b),
        Yaml::Array(a) => Value::Array(a.iter().map(yaml_to_json).collect()),
        Yaml::Hash(h) => Value::Object(
            h.iter()
                .map(|(k, v)| {
                    let key = match k {
                        Yaml::String(s) => s.clone(),
                        Yaml::Integer(i) => i.to_string(),
                        Yaml::Boolean(b) => b.to_string(),
                        other => format!("{other:?}"),
                    };
                    (key, yaml_to_json(v))
                })
                .collect(),
        ),
        _ => Value::Null,
    }
}

/// Line of each resource under the top-level `resources:` key of a YAML
/// program, by logical name.
pub fn yaml_resource_lines(text: &str) -> HashMap<String, usize> {
    let mut lines = HashMap::new();
    let mut in_resources = false;
    let mut indent: Option<usize> = None;
    for (i, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let depth = line.len() - trimmed.len();
        if depth == 0 {
            in_resources = trimmed.starts_with("resources:");
            indent = None;
            continue;
        }
        if !in_resources {
            continue;
        }
        let level = *indent.get_or_insert(depth);
        if depth == level {
            if let Some((name, _)) = trimmed.split_once(':') {
                lines.insert(name.trim().trim_matches('"').trim_matches('\'').to_string(), i + 1);
            }
        }
    }
    lines
}

/// Fill in `Pulumi.yaml:<line>` for the resources of a YAML program, whose
/// preview reports no position of its own.
pub fn annotate_yaml_sources(resources: &mut [Resource], project: &Path) {
    let Ok(text) = std::fs::read_to_string(project) else { return };
    let file = project.file_name().and_then(|f| f.to_str()).unwrap_or("Pulumi.yaml").to_string();
    let lines = yaml_resource_lines(&text);
    for r in resources.iter_mut().filter(|r| r.source.is_none()) {
        if let Some(line) = lines.get(&r.name) {
            r.source = Some(format!("{file}:{line}"));
        }
    }
}

// ───────────────────────── YAML program, no CLI ─────────────────────────

struct YamlScope<'a> {
    project: String,
    stack: String,
    resources: &'a BTreeMap<String, (String, Value)>,
    variables: Map<String, Value>,
    config: Map<String, Value>,
}

/// A Pulumi YAML program read directly: literals as written, values that
/// come from another resource unknown (with the dependency recorded so the
/// links still resolve), config values from their project defaults.
pub fn yaml_program(project: &Path) -> Result<Program, ProviderError> {
    let doc = load_yaml(project)?;
    let json = yaml_to_json(&doc);
    let name = json["name"].as_str().unwrap_or("project").to_string();

    let mut config = Map::new();
    if let Some(Value::Object(c)) = json.get("config") {
        for (k, v) in c {
            let value = match v {
                Value::Object(spec) => spec.get("default").or_else(|| spec.get("value")).cloned(),
                other => Some(other.clone()),
            };
            if let Some(v) = value {
                config.insert(k.clone(), v.clone());
                // `aws:region` is read as `${aws:region}`, a project key as
                // either `${key}` or `${project:key}`.
                if let Some((_, short)) = k.split_once(':') {
                    if k.starts_with(&format!("{name}:")) {
                        config.insert(short.to_string(), v);
                    }
                }
            }
        }
    }

    let mut resources: BTreeMap<String, (String, Value)> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    if let Some(Value::Object(rs)) = json.get("resources") {
        for (rname, spec) in rs {
            // `get:` resources are looked up, not created.
            if spec.get("get").is_some() {
                continue;
            }
            let Some(ty) = spec.get("type").and_then(|t| t.as_str()) else { continue };
            resources.insert(rname.clone(), (ty.to_string(), spec.get("properties").cloned().unwrap_or(Value::Object(Map::new()))));
            order.push(rname.clone());
        }
    }

    let mut scope = YamlScope { project: name.clone(), stack: "kxn-offline".into(), resources: &resources, variables: Map::new(), config };
    // Variables in declaration order; one may use an earlier one.
    if let Some(Value::Object(vars)) = json.get("variables") {
        for (k, v) in vars {
            let mut deps = BTreeSet::new();
            let resolved = scope.resolve(v, &mut deps);
            scope.variables.insert(k.clone(), resolved);
        }
    }

    let mut out = Vec::new();
    for rname in &order {
        let (ty, props) = &resources[rname];
        let mut inputs = Map::new();
        let mut deps_map = BTreeMap::new();
        if let Value::Object(p) = props {
            for (k, v) in p {
                let mut deps = BTreeSet::new();
                inputs.insert(k.clone(), scope.resolve(v, &mut deps));
                deps_map.insert(k.clone(), deps.into_iter().collect::<Vec<_>>());
            }
        }
        let urn = scope.urn(ty, rname);
        let mut res = Resource::new(&urn, ty, &Value::Object(inputs));
        res.deps = deps_map;
        out.push(res);
    }
    annotate_yaml_sources(&mut out, project);
    Ok(Program { kind: SourceKind::YamlProgram, resources: out, notes: Vec::new() })
}

impl YamlScope<'_> {
    fn urn(&self, ty: &str, name: &str) -> String {
        format!("urn:pulumi:{}::{}::{}::{}", self.stack, self.project, ty, name)
    }

    fn resolve(&self, v: &Value, deps: &mut BTreeSet<String>) -> Value {
        match v {
            Value::String(s) => self.interpolate(s, deps),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.resolve(x, deps)).collect()),
            Value::Object(m) if m.len() == 1 && m.keys().next().is_some_and(|k| k.starts_with("fn::")) => {
                let (f, arg) = m.iter().next().expect("one entry");
                let arg = self.resolve(arg, deps);
                match f.as_str() {
                    "fn::toJSON" if !super::record::has_unknown(&arg) => Value::String(arg.to_string()),
                    "fn::join" => match arg.as_array().map(|a| a.as_slice()) {
                        Some([Value::String(sep), Value::Array(items)]) if !super::record::has_unknown(&arg) => Value::String(
                            items.iter().map(|i| i.as_str().map(String::from).unwrap_or_else(|| i.to_string())).collect::<Vec<_>>().join(sep),
                        ),
                        _ => Value::String(UNKNOWN.into()),
                    },
                    // Invokes, secrets, assets, file reads: not known offline.
                    _ => Value::String(UNKNOWN.into()),
                }
            }
            Value::Object(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), self.resolve(x, deps))).collect()),
            other => other.clone(),
        }
    }

    /// `${ref}` alone keeps the referenced value's type; inside a longer
    /// string it is spliced as text, and any unknown part makes it unknown.
    fn interpolate(&self, s: &str, deps: &mut BTreeSet<String>) -> Value {
        if !s.contains("${") {
            return Value::String(s.to_string());
        }
        if let Some(inner) = s.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
            if !inner.contains("${") && !inner.contains('}') {
                return self.reference(inner, deps);
            }
        }
        let mut out = String::new();
        let mut rest = s;
        let mut unknown = false;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let Some(end) = after.find('}') else {
                out.push_str(&rest[start..]);
                rest = "";
                break;
            };
            match self.reference(&after[..end], deps) {
                Value::String(v) if v == UNKNOWN => unknown = true,
                Value::String(v) => out.push_str(&v),
                other => out.push_str(&other.to_string()),
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        if unknown {
            Value::String(UNKNOWN.into())
        } else {
            Value::String(out)
        }
    }

    fn reference(&self, path: &str, deps: &mut BTreeSet<String>) -> Value {
        let path = path.trim();
        match path {
            "pulumi.stack" => return Value::String(self.stack.clone()),
            "pulumi.project" => return Value::String(self.project.clone()),
            _ => {}
        }
        if let Some(v) = self.config.get(path) {
            return v.clone();
        }
        let head = path.split(['.', '[']).next().unwrap_or(path);
        if let Some(v) = self.variables.get(head) {
            let rest = &path[head.len()..];
            if rest.is_empty() {
                return v.clone();
            }
            let pointer = rest.trim_start_matches('.').split('.').collect::<Vec<_>>().join("/");
            return v.pointer(&format!("/{pointer}")).cloned().unwrap_or(Value::String(UNKNOWN.into()));
        }
        if let Some((ty, _)) = self.resources.get(head) {
            deps.insert(self.urn(ty, head));
        }
        Value::String(UNKNOWN.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn source_positions_inside_the_project_only() {
        let s = json!({ "sourcePosition": "project:///../../go/pkg/mod/x.go#3",
                        "stackTrace": [{ "sourcePosition": "project:///node_modules/@pulumi/x.js#9" },
                                       { "sourcePosition": "project:///index.ts#42,7" }] });
        assert_eq!(source_position(&s).as_deref(), Some("index.ts:42"));
        assert_eq!(source_position(&json!({ "sourcePosition": "project:///../x.go#1" })), None);
    }

    #[test]
    fn yaml_resource_lines_are_found_under_resources() {
        let text = "name: p\nruntime: yaml\nresources:\n  # c\n  a-bucket:\n    type: aws:s3:BucketV2\n    properties:\n      x: 1\n  b:\n    type: t\noutputs:\n  a: 1\n";
        let lines = yaml_resource_lines(text);
        assert_eq!(lines.get("a-bucket"), Some(&5));
        assert_eq!(lines.get("b"), Some(&9));
        assert_eq!(lines.get("x"), None);
        assert_eq!(lines.len(), 2);
    }
}
