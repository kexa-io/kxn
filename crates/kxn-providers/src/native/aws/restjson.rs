//! Helpers for the REST-JSON services (EFS, Backup, OpenSearch, GuardDuty,
//! Security Hub, Macie, Inspector) and for telling an AWS "not configured"
//! answer apart from a failed call.

use std::collections::BTreeMap;

use super::prelude::*;

impl AwsProvider {
    /// One REST call that answers JSON. `body` is sent as `application/json`
    /// (POST operations such as Inspector's `BatchGetAccountStatus`); `None`
    /// sends no body.
    ///
    /// `path` starts with `/` and is already percent-encoded.
    pub(super) async fn rest_json(
        &self,
        service: &Service,
        method: &str,
        path: &str,
        query: &[(String, String)],
        body: Option<&Value>,
    ) -> Result<Value, ProviderError> {
        let what = format!("{} {method} {path}", service.env_id);
        let mut headers = BTreeMap::new();
        let payload = match body {
            Some(b) => {
                headers.insert("content-type".to_string(), "application/json".to_string());
                serde_json::to_vec(b)
                    .map_err(|e| ProviderError::Api(format!("{what}: cannot encode body: {e}")))?
            }
            None => Vec::new(),
        };
        let text = self
            .signed_call(service, method, path, query, headers, payload, &what)
            .await?;
        if text.trim().is_empty() {
            return Ok(Value::Object(Map::new()));
        }
        serde_json::from_str(&text)
            .map_err(|e| ProviderError::Api(format!("{what}: invalid JSON response: {e}")))
    }
}

/// True when `err` is the AWS error `code`.
///
/// Several APIs answer "this setting was never configured" with an error
/// (`NoSuchBucketPolicy`, `PolicyNotFound`, `NoSuchPublicAccessBlockConfiguration`…)
/// whose meaning is documented, so the caller turns that one code into the
/// documented value. The code is matched as a whole word in the message the
/// transport builds (`<call> (<status>) <code>: <body>`), which carries the
/// body of every AWS error dialect, including EFS's `ErrorCode` field that the
/// transport does not parse.
pub(super) fn is_aws_error(err: &ProviderError, code: &str) -> bool {
    let message = match err {
        ProviderError::Api(m) | ProviderError::NotFound(m) | ProviderError::Auth(m) => m,
        _ => return false,
    };
    message.match_indices(code).any(|(i, _)| {
        let before = message[..i].chars().next_back();
        let after = message[i + code.len()..].chars().next();
        let boundary = |c: Option<char>| !c.is_some_and(|c| c.is_ascii_alphanumeric());
        boundary(before) && boundary(after)
    })
}

/// A path segment from a resource name, percent-encoded.
pub(super) fn segment(name: &str) -> String {
    crate::aws_sigv4::uri_encode(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_code_is_matched_as_a_whole_word() {
        let e = ProviderError::Api(
            r#"EFS GET /x (404 Not Found) : {"ErrorCode":"PolicyNotFound","Message":"none"}"#
                .to_string(),
        );
        assert!(is_aws_error(&e, "PolicyNotFound"));
        assert!(!is_aws_error(&e, "Policy"));
        assert!(!is_aws_error(&ProviderError::Timeout, "PolicyNotFound"));
    }
}
