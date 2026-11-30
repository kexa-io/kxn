//! A minimal XML reader for the Query-protocol services (IAM, EC2, RDS, SNS…).

use serde_json::{Map, Value};

/// Minimal XML reader for the IAM Query protocol.
///
/// The workspace has no XML dependency and this file may not add one, so this
/// covers exactly the subset IAM emits: elements, text, self-closing tags,
/// comments, the XML declaration, and the five predefined entities. Attributes
/// are skipped — IAM puts data in elements, never in attributes. Repeated
/// sibling elements (`<member>`) collapse into an array.
///
/// Returns the root element's content, so `/GetAccountSummaryResult/SummaryMap`
/// addresses the same path a JSON reader would use.
pub(super) fn parse_xml(input: &str) -> Option<Value> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    // (element name, children, accumulated text)
    let mut stack: Vec<(String, Map<String, Value>, String)> = Vec::new();
    let mut root: Option<Value> = None;

    while pos < bytes.len() {
        let Some(open) = find_byte(bytes, pos, b'<') else {
            break;
        };
        if open > pos {
            if let Some(top) = stack.last_mut() {
                top.2.push_str(&unescape_xml(&input[pos..open]));
            }
        }
        // An unterminated tag means the document is truncated; the caller gets
        // None rather than a half-read body.
        let close = find_byte(bytes, open + 1, b'>')?;
        let tag = &input[open + 1..close];
        pos = close + 1;

        if tag.starts_with('?') || tag.starts_with('!') {
            continue; // declaration, comment, doctype
        }

        if let Some(name) = tag.strip_prefix('/') {
            let (open_name, children, text) = stack.pop()?;
            if open_name != name.trim() {
                return None;
            }
            let value = if children.is_empty() {
                Value::String(text.trim().to_string())
            } else {
                Value::Object(children)
            };
            match stack.last_mut() {
                Some(parent) => insert_repeatable(&mut parent.1, &open_name, value),
                None => root = Some(value),
            }
            continue;
        }

        let self_closing = tag.ends_with('/');
        let name = tag
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            return None;
        }
        if self_closing {
            match stack.last_mut() {
                Some(parent) => {
                    insert_repeatable(&mut parent.1, &name, Value::String(String::new()))
                }
                None => root = Some(Value::String(String::new())),
            }
        } else {
            stack.push((name, Map::new(), String::new()));
        }
    }

    stack.is_empty().then_some(root).flatten()
}

/// Second and further siblings of the same name turn the entry into an array.
fn insert_repeatable(map: &mut Map<String, Value>, name: &str, value: Value) {
    match map.get_mut(name) {
        Some(Value::Array(existing)) => existing.push(value),
        Some(slot) => {
            let first = slot.take();
            *slot = Value::Array(vec![first, value]);
        }
        None => {
            map.insert(name.to_string(), value);
        }
    }
}

fn find_byte(haystack: &[u8], from: usize, needle: u8) -> Option<usize> {
    haystack[from..]
        .iter()
        .position(|b| *b == needle)
        .map(|i| i + from)
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp..];
        match after.find(';').map(|end| (&after[1..end], end)) {
            Some((entity, end)) => {
                match entity {
                    "amp" => out.push('&'),
                    "lt" => out.push('<'),
                    "gt" => out.push('>'),
                    "quot" => out.push('"'),
                    "apos" => out.push('\''),
                    numeric if numeric.starts_with('#') => {
                        let parsed = if let Some(hex) = numeric
                            .strip_prefix("#x")
                            .or_else(|| numeric.strip_prefix("#X"))
                        {
                            u32::from_str_radix(hex, 16).ok()
                        } else {
                            numeric[1..].parse::<u32>().ok()
                        };
                        match parsed.and_then(char::from_u32) {
                            Some(c) => out.push(c),
                            None => out.push_str(&after[..=end]),
                        }
                    }
                    _ => out.push_str(&after[..=end]),
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(after);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Depth-first search for the first element with this name — used only to pull
/// `<Code>` out of an IAM error body, whose nesting differs between services.
pub(super) fn find_first<'a>(doc: &'a Value, name: &str) -> Option<&'a Value> {
    match doc {
        Value::Object(map) => {
            if let Some(hit) = map.get(name) {
                return Some(hit);
            }
            map.values().find_map(|v| find_first(v, name))
        }
        Value::Array(items) => items.iter().find_map(|v| find_first(v, name)),
        _ => None,
    }
}

/// `<Xs><member>…</member></Xs>` — one member parses to an object, several to an
/// array, and none to nothing. All three have to walk the same way.
pub(super) fn members(list: Option<&Value>) -> Vec<&Value> {
    repeated(list, "member")
}

/// Children named `tag` of `list`, one or many alike: `members` for IAM, RDS
/// and SNS (`<member>`), `repeated(list, "item")` for EC2 (`<item>`).
pub(super) fn repeated<'a>(list: Option<&'a Value>, tag: &str) -> Vec<&'a Value> {
    match list.and_then(|l| l.get(tag)) {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single) => vec![single],
        None => Vec::new(),
    }
}

/// IAM paginates with `IsTruncated` + `Marker`.
pub(super) fn next_marker(result: &Value) -> Option<String> {
    let truncated = result
        .get("IsTruncated")
        .and_then(|v| v.as_str())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if !truncated {
        return None;
    }
    result
        .get("Marker")
        .and_then(|v| v.as_str())
        .filter(|m| !m.is_empty())
        .map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn xml_handles_entities_self_closing_tags_and_declarations() {
        let xml = r#"<?xml version="1.0"?>
<!-- a comment -->
<Root><Text>a &amp; b &lt;c&gt; &#65;</Text><Empty/><Nested><X>1</X></Nested></Root>"#;
        let doc = parse_xml(xml).unwrap();
        assert_eq!(doc["Text"], json!("a & b <c> A"));
        assert_eq!(doc["Empty"], json!(""));
        assert_eq!(doc["Nested"]["X"], json!("1"));
    }

    #[test]
    fn unbalanced_xml_is_rejected_rather_than_half_read() {
        assert!(parse_xml("<A><B>1</A>").is_none());
        assert!(parse_xml("<A><B>1</B>").is_none());
        assert!(parse_xml("not xml at all").is_none());
    }

    /// A single `<member>` parses to an object and several to an array; both
    /// have to walk the same way or a one-certificate account reads as zero.
    #[test]
    fn one_member_and_many_members_walk_alike() {
        let one = parse_xml("<R><L><member><A>1</A></member></L></R>").unwrap();
        let many =
            parse_xml("<R><L><member><A>1</A></member><member><A>2</A></member></L></R>").unwrap();
        assert_eq!(members(one.get("L")).len(), 1);
        assert_eq!(members(many.get("L")).len(), 2);
        assert_eq!(members(None).len(), 0);
    }
}
