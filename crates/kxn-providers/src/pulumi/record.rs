//! Reading Pulumi inputs and building the records the rules read.
//!
//! A preview describes resources that do not exist yet, so every input has
//! three states: absent (the program did not set it), unknown (it depends on a
//! value only known after deployment, such as another resource's ID) and
//! known. The records keep that distinction: an unknown field is listed under
//! [`kxn_core::UNKNOWN_PROPERTIES_KEY`] and left out, and the scan loop gives
//! no verdict to a rule that depends on it. An absent field is either given
//! the value the cloud documents for "not set" — and the record says so under
//! `_pulumi.defaults` — or, when the cloud decides at creation time (an
//! account default, the subnet's settings), treated as unknown.

use serde_json::{json, Map, Value};

use super::Resource;

/// The value Pulumi writes in place of an input that is unknown during a
/// preview (`UnknownStringValue` in the Pulumi SDK).
pub const UNKNOWN: &str = "04da6b54-80e4-46f7-96ec-b56ff0331ba9";

/// Pulumi's signature key for a secret value in state and preview JSON.
const SECRET_SIG: &str = "4dabf18193072939515e22adb298388d";

/// Written in place of a value that will exist but is chosen at deployment
/// (an ARN, a generated ID), for fields whose rules only ask "is it set?".
pub(crate) const COMPUTED: &str = "(computed at deployment)";

/// One input of a resource.
#[derive(Debug, Clone, Copy)]
pub(crate) enum In<'a> {
    Absent,
    Unknown,
    Known(&'a Value),
}

impl<'a> In<'a> {
    pub fn known(self) -> Option<&'a Value> {
        match self {
            In::Known(v) => Some(v),
            _ => None,
        }
    }
    pub fn is_unknown(self) -> bool {
        matches!(self, In::Unknown)
    }
    pub fn is_absent(self) -> bool {
        matches!(self, In::Absent)
    }
    pub fn str(self) -> Option<&'a str> {
        self.known().and_then(|v| v.as_str())
    }
    /// A boolean, accepting the `"true"`/`"false"` strings a YAML program or
    /// a stack config can carry.
    pub fn bool(self) -> Option<bool> {
        match self.known()? {
            Value::Bool(b) => Some(*b),
            Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
            Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }
    pub fn i64(self) -> Option<i64> {
        match self.known()? {
            Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }
}

/// Does `v` hold an unknown anywhere inside?
pub(crate) fn has_unknown(v: &Value) -> bool {
    match v {
        Value::String(s) => s == UNKNOWN,
        Value::Array(a) => a.iter().any(has_unknown),
        Value::Object(m) => m.values().any(has_unknown),
        _ => false,
    }
}

/// The input at a dot path (`metadataOptions.httpTokens`, `rules.0.x`).
/// A value with an unknown anywhere inside is unknown as a whole.
pub(crate) fn input<'a>(root: &'a Value, path: &str) -> In<'a> {
    let mut cur = root;
    for part in path.split('.') {
        if cur.as_str() == Some(UNKNOWN) {
            return In::Unknown;
        }
        cur = match cur {
            Value::Object(m) => match m.get(part) {
                Some(v) => v,
                None => return In::Absent,
            },
            Value::Array(a) => match part.parse::<usize>().ok().and_then(|i| a.get(i)) {
                Some(v) => v,
                None => return In::Absent,
            },
            _ => return In::Absent,
        };
    }
    if cur.is_null() {
        In::Absent
    } else if has_unknown(cur) {
        In::Unknown
    } else {
        In::Known(cur)
    }
}

/// The value at a dot path as written, unknowns inside it included: for a
/// list whose elements are read one by one.
pub(crate) fn raw<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for part in path.split('.') {
        cur = match cur {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur).filter(|v| !v.is_null())
}

/// Inputs as Pulumi writes them, made plain: the `__defaults` bookkeeping
/// removed and secrets replaced by their value when the JSON carries it, by
/// an unknown otherwise (a secret is never shown, so it cannot be judged).
pub(crate) fn clean(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            if m.contains_key(SECRET_SIG) {
                if let Some(p) = m.get("plaintext").and_then(|p| p.as_str()) {
                    return serde_json::from_str(p).map(|v: Value| clean(&v)).unwrap_or(Value::String(UNKNOWN.into()));
                }
                if let Some(value) = m.get("value") {
                    return clean(value);
                }
                return Value::String(UNKNOWN.into());
            }
            Value::Object(
                m.iter()
                    .filter(|(k, _)| k.as_str() != "__defaults")
                    .map(|(k, v)| (k.clone(), clean(v)))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(clean).collect()),
        Value::String(s) if s == "[secret]" => Value::String(UNKNOWN.into()),
        other => other.clone(),
    }
}

/// `serverSideEncryptionConfiguration` → `server_side_encryption_configuration`.
pub(crate) fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// A Pulumi value in the Terraform shape the AWS rules are written against:
/// snake_case keys, and a nested block (an object in Pulumi) as a list of one
/// (`versioning.0.enabled`). Pulumi's AWS provider is generated from the
/// Terraform one, so this is the same data under the names the rules use.
pub(crate) fn tf_shape(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let v = match v {
                        Value::Object(_) => Value::Array(vec![tf_shape(v)]),
                        other => tf_shape(other),
                    };
                    (snake(k), v)
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(tf_shape).collect()),
        other => other.clone(),
    }
}

/// A record for one object a rule reads, built from one Pulumi resource.
pub(crate) struct Record {
    map: Map<String, Value>,
    unknown: Vec<String>,
    defaults: Map<String, Value>,
}

impl Record {
    pub fn new(res: &Resource) -> Self {
        let mut pulumi = json!({
            "urn": res.urn,
            "name": res.name,
            "type": res.type_token,
        });
        if let Some(src) = &res.source {
            pulumi["source"] = Value::String(src.clone());
        }
        let mut map = Map::new();
        map.insert("_pulumi".into(), pulumi);
        Record { map, unknown: Vec::new(), defaults: Map::new() }
    }

    pub fn set(&mut self, key: &str, value: impl Into<Value>) -> &mut Self {
        self.map.insert(key.to_string(), value.into());
        self
    }

    /// The field has no value before deployment.
    pub fn unknown(&mut self, key: &str) -> &mut Self {
        self.map.remove(key);
        if !self.unknown.iter().any(|k| k == key) {
            self.unknown.push(key.to_string());
        }
        self
    }

    /// The program did not set the field and `value` is what the cloud
    /// documents for that case.
    pub fn default(&mut self, key: &str, value: impl Into<Value>, why: &str) -> &mut Self {
        self.set(key, value);
        self.defaults.insert(key.to_string(), Value::String(why.to_string()));
        self
    }

    /// Record that the value already at `field` (a path) is the cloud's
    /// documented default rather than something the program set.
    pub fn note_default(&mut self, field: &str, why: &str) -> &mut Self {
        self.defaults.insert(field.to_string(), Value::String(why.to_string()));
        self
    }

    /// A boolean input: its value, the documented default when absent, or
    /// unknown (also when absent and `default` is `None`).
    pub fn bool_input(&mut self, key: &str, inp: In, default: Option<(bool, &str)>) -> &mut Self {
        match (inp, default) {
            (In::Known(_), _) if inp.bool().is_some() => self.set(key, inp.bool().unwrap_or_default()),
            (In::Absent, Some((d, why))) => self.default(key, d, why),
            _ => self.unknown(key),
        }
    }

    /// An integer input, same contract as [`Record::bool_input`].
    pub fn int_input(&mut self, key: &str, inp: In, default: Option<(i64, &str)>) -> &mut Self {
        match (inp, default) {
            (In::Known(_), _) if inp.i64().is_some() => self.set(key, inp.i64().unwrap_or_default()),
            (In::Absent, Some((d, why))) => self.default(key, d, why),
            _ => self.unknown(key),
        }
    }

    /// A string input; absent is `default` when given, unknown otherwise.
    pub fn str_input(&mut self, key: &str, inp: In, default: Option<(&str, &str)>) -> &mut Self {
        match (inp, default) {
            (In::Known(v), _) => self.set(key, v.clone()),
            (In::Absent, Some((d, why))) => self.default(key, d, why),
            _ => self.unknown(key),
        }
    }

    /// The resource's own name: known, or unknown when the cloud or the
    /// program picks it at deployment.
    pub fn name_input(&mut self, inp: In) -> &mut Self {
        match inp.str() {
            Some(s) => self.set("name", s),
            None => self.unknown("name"),
        }
    }

    pub fn finish(mut self) -> Value {
        if !self.defaults.is_empty() {
            if let Some(p) = self.map.get_mut("_pulumi") {
                p["defaults"] = Value::Object(std::mem::take(&mut self.defaults));
            }
        }
        self.map.insert(
            kxn_core::UNKNOWN_PROPERTIES_KEY.into(),
            Value::Array(self.unknown.into_iter().map(Value::String).collect()),
        );
        Value::Object(self.map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_have_three_states() {
        let v = json!({ "a": { "b": true }, "u": UNKNOWN, "l": [1, UNKNOWN], "n": null });
        assert_eq!(input(&v, "a.b").bool(), Some(true));
        assert!(input(&v, "u").is_unknown());
        assert!(input(&v, "u.deeper").is_unknown());
        assert!(input(&v, "l").is_unknown(), "a list with an unknown element is unknown");
        assert!(input(&v, "missing").is_absent());
        assert!(input(&v, "n").is_absent());
    }

    #[test]
    fn clean_drops_bookkeeping_and_hides_secrets() {
        let v = json!({
            "__defaults": ["name"],
            "name": "x",
            "pw": { SECRET_SIG: "1b47061264138c4ac30d75fd1eb44270", "ciphertext": "abc" },
            "shown": { SECRET_SIG: "1b47061264138c4ac30d75fd1eb44270", "plaintext": "\"v\"" },
            "list": [{ "__defaults": [], "k": 1 }],
        });
        assert_eq!(
            clean(&v),
            json!({ "name": "x", "pw": UNKNOWN, "shown": "v", "list": [{ "k": 1 }] })
        );
    }

    #[test]
    fn terraform_shape_is_snake_case_with_blocks_as_lists_of_one() {
        let v = json!({ "applyServerSideEncryptionByDefault": { "sseAlgorithm": "aws:kms" }, "bucketKeyEnabled": true });
        assert_eq!(
            tf_shape(&v),
            json!({ "apply_server_side_encryption_by_default": [{ "sse_algorithm": "aws:kms" }], "bucket_key_enabled": true })
        );
    }
}
