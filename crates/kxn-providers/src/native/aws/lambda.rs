//! Lambda functions (REST API 2015-03-31): configuration from
//! `ListFunctions`, resource policy from `GetPolicy` and the function URL of
//! the unqualified function from `GetFunctionUrlConfig`. URLs attached to an
//! alias are not read.
//!
//! API reference: <https://docs.aws.amazon.com/lambda/latest/api/>.

use super::prelude::*;
use super::scan_helpers::{parse_policy, policy_allows_everyone, secret_variable_names};

const LAMBDA: Service = Service {
    env_id: "LAMBDA",
    signing_name: "lambda",
    host: Host::Regional("lambda"),
};

pub(super) const OBJECTS: &[AwsObject] = &[AwsObject::native("lambda_function", |p, _| {
    Box::pin(p.gather_lambda_functions())
})];

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

/// One `FunctionConfiguration`, its resource policy (`None`: the function
/// has none) and its function URL configurations.
fn normalize_function(f: &Value, policy: Option<&Value>, urls: &[Value]) -> Value {
    let subnets = f
        .pointer("/VpcConfig/SubnetIds")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let public_url = urls.iter().any(|u| s(u, "AuthType") == "NONE");
    let cors_any_origin = urls.iter().any(|u| {
        u.pointer("/Cors/AllowOrigins")
            .and_then(|v| v.as_array())
            .is_some_and(|o| o.iter().any(|x| x.as_str() == Some("*")))
    });
    let has_env = f
        .pointer("/Environment/Variables")
        .and_then(|v| v.as_object())
        .is_some_and(|m| !m.is_empty());
    json!({
        "name": s(f, "FunctionName"),
        "arn": s(f, "FunctionArn"),
        // Container-image functions have no runtime.
        "runtime": s(f, "Runtime"),
        "package_type": f.get("PackageType").and_then(|v| v.as_str()).unwrap_or("Zip"),
        "policy_is_public": policy.is_some_and(policy_allows_everyone),
        "has_public_url": public_url,
        "url_cors_allows_any_origin": cors_any_origin,
        "env_secret_variables": secret_variable_names(f.pointer("/Environment/Variables")),
        "env_encrypted_with_cmk": !has_env || !s(f, "KMSKeyArn").is_empty(),
        "in_vpc": subnets > 0,
        "vpc_subnet_count": subnets,
        "tracing_active": f.pointer("/TracingConfig/Mode").and_then(|v| v.as_str()) == Some("Active"),
        "has_dead_letter_queue": f.pointer("/DeadLetterConfig/TargetArn")
            .and_then(|v| v.as_str())
            .is_some_and(|t| !t.is_empty()),
    })
}

impl AwsProvider {
    async fn lambda_get(
        &self,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Value, ProviderError> {
        let text = self.rest_call(&LAMBDA, "GET", path, query).await?;
        serde_json::from_str(&text)
            .map_err(|e| ProviderError::Api(format!("Lambda GET {path}: invalid JSON: {e}")))
    }

    /// Every page of a Lambda listing that paginates with `Marker` /
    /// `NextMarker`.
    async fn lambda_list(&self, path: &str, key: &str) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let mut query = vec![("MaxItems".to_string(), "50".to_string())];
            if let Some(m) = &marker {
                query.push(("Marker".to_string(), m.clone()));
            }
            let page = self.lambda_get(path, &query).await?;
            if let Some(items) = page.get(key).and_then(|v| v.as_array()) {
                out.extend(items.iter().cloned());
            }
            marker = page
                .get("NextMarker")
                .and_then(|v| v.as_str())
                .filter(|m| !m.is_empty())
                .map(String::from);
            if marker.is_none() {
                return Ok(out);
            }
        }
    }

    async fn gather_lambda_functions(&self) -> Result<Vec<Value>, ProviderError> {
        let functions = self
            .lambda_list("/2015-03-31/functions/", "Functions")
            .await?;
        self.fan_out(functions, |f: Value| async move {
            let f = &f;
            let name = s(f, "FunctionName");
            // No resource policy answers ResourceNotFoundException: the
            // function is invocable only through IAM, which is private.
            let policy = match self
                .lambda_get(&format!("/2015-03-31/functions/{name}/policy"), &[])
                .await
            {
                Ok(answer) => {
                    let raw = s(&answer, "Policy");
                    Some(parse_policy(raw).ok_or_else(|| {
                        ProviderError::Api(format!("Lambda GetPolicy {name}: policy is not JSON"))
                    })?)
                }
                Err(ProviderError::NotFound(_)) => None,
                Err(e) => return Err(e),
            };
            // No URL answers ResourceNotFoundException.
            let urls = match self
                .lambda_get(&format!("/2021-10-31/functions/{name}/url"), &[])
                .await
            {
                Ok(url) => vec![url],
                Err(ProviderError::NotFound(_)) => Vec::new(),
                Err(e) => return Err(e),
            };
            Ok(normalize_function(f, policy.as_ref(), &urls))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `ListFunctions` item, as in
    /// <https://docs.aws.amazon.com/lambda/latest/api/API_FunctionConfiguration.html>,
    /// and a `GetPolicy` answer of
    /// <https://docs.aws.amazon.com/lambda/latest/api/API_GetPolicy.html>.
    #[test]
    fn normalizes_a_function_with_its_policy_and_url() {
        let f = json!({
            "FunctionName": "my-function",
            "FunctionArn": "arn:aws:lambda:us-west-2:123456789012:function:my-function",
            "Runtime": "python3.8",
            "Role": "arn:aws:iam::123456789012:role/lambda-role",
            "Handler": "index.handler",
            "Environment": { "Variables": { "DB_PASSWORD": "Pa55w0rd-literal", "STAGE": "prod" } },
            "TracingConfig": { "Mode": "PassThrough" },
            "VpcConfig": { "SubnetIds": [], "SecurityGroupIds": [] },
            "PackageType": "Zip"
        });
        let get_policy = json!({
            "Policy": "{\"Version\":\"2012-10-17\",\"Id\":\"default\",\"Statement\":[{\"Sid\":\"public\",\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"lambda:InvokeFunction\",\"Resource\":\"arn:aws:lambda:us-west-2:123456789012:function:my-function\"}]}",
            "RevisionId": "4843f2f6-7c59-4fda-b484-afd0bc0e22b8"
        });
        let policy = parse_policy(s(&get_policy, "Policy")).unwrap();
        let urls = vec![
            json!({ "FunctionUrl": "https://abc.lambda-url.us-west-2.on.aws/",
            "AuthType": "NONE", "Cors": { "AllowOrigins": ["*"] } }),
        ];
        let n = normalize_function(&f, Some(&policy), &urls);
        assert_eq!(n["runtime"], json!("python3.8"));
        assert_eq!(n["policy_is_public"], json!(true));
        assert_eq!(n["has_public_url"], json!(true));
        assert_eq!(n["url_cors_allows_any_origin"], json!(true));
        assert_eq!(n["env_secret_variables"], json!(["DB_PASSWORD"]));
        assert_eq!(n["env_encrypted_with_cmk"], json!(false));
        assert_eq!(n["in_vpc"], json!(false));
        assert_eq!(n["tracing_active"], json!(false));
        assert_eq!(n["has_dead_letter_queue"], json!(false));

        let private = normalize_function(
            &json!({ "FunctionName": "f", "PackageType": "Image",
                     "VpcConfig": { "SubnetIds": ["subnet-a", "subnet-b"] },
                     "TracingConfig": { "Mode": "Active" },
                     "DeadLetterConfig": { "TargetArn": "arn:aws:sqs:us-west-2:123456789012:dlq" } }),
            None,
            &[json!({ "AuthType": "AWS_IAM" })],
        );
        assert_eq!(private["runtime"], json!(""));
        assert_eq!(private["policy_is_public"], json!(false));
        assert_eq!(private["has_public_url"], json!(false));
        assert_eq!(private["env_encrypted_with_cmk"], json!(true));
        assert_eq!(private["in_vpc"], json!(true));
        assert_eq!(private["tracing_active"], json!(true));
        assert_eq!(private["has_dead_letter_queue"], json!(true));
    }
}
