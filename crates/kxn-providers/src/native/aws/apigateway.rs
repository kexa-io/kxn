//! API Gateway: REST APIs (v1) with their stages, authorizers, methods and
//! custom domain names, and HTTP / WebSocket APIs (v2) with their stages and
//! routes. Both are REST-JSON APIs on `apigateway.<region>.amazonaws.com`.
//!
//! API references:
//! <https://docs.aws.amazon.com/apigateway/latest/api/>,
//! <https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/>.

use std::collections::BTreeMap;

use super::prelude::*;

const APIGATEWAY: Service = Service {
    env_id: "API_GATEWAY",
    signing_name: "apigateway",
    host: Host::Regional("apigateway"),
};
const APIGATEWAYV2: Service = Service {
    env_id: "APIGATEWAYV2",
    signing_name: "apigateway",
    host: Host::Regional("apigateway"),
};

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("aws_apigateway_rest_api", |p, _| {
        Box::pin(p.gather_rest_apis())
    }),
    AwsObject::native("aws_apigateway_stage", |p, _| {
        Box::pin(p.gather_rest_api_stages())
    }),
    AwsObject::native("aws_apigateway_domain_name", |p, _| {
        Box::pin(p.gather_domain_names())
    }),
    AwsObject::native("aws_apigatewayv2_api", |p, _| Box::pin(p.gather_v2_apis())),
    AwsObject::native("aws_apigatewayv2_stage", |p, _| {
        Box::pin(p.gather_v2_stages())
    }),
];

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or_default()
}

/// The items of an API Gateway v1 collection: `{"item": [...]}` with
/// `Accept: application/json`, `{"_embedded": {"item": ...}}` in HAL form.
fn v1_items(page: &Value) -> Vec<Value> {
    let raw = page.get("item").or_else(|| page.pointer("/_embedded/item"));
    match raw {
        Some(Value::Array(items)) => items.clone(),
        Some(single @ Value::Object(_)) => vec![single.clone()],
        _ => Vec::new(),
    }
}

fn endpoint_types(api: &Value) -> Vec<&str> {
    api.pointer("/endpointConfiguration/types")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|t| t.as_str()).collect())
        .unwrap_or_default()
}

/// One REST API, its authorizers and its resources (with their methods).
/// `None` when a method came back without its `authorizationType`.
fn normalize_rest_api(api: &Value, authorizers: usize, resources: &[Value]) -> Option<Value> {
    let mut methods = 0usize;
    let mut open: Vec<String> = Vec::new();
    for r in resources {
        let Some(map) = r.get("resourceMethods").and_then(|m| m.as_object()) else {
            continue;
        };
        for (verb, method) in map {
            // CORS preflight is answered without credentials by design.
            if verb == "OPTIONS" {
                continue;
            }
            methods += 1;
            if method.get("authorizationType")?.as_str()? == "NONE" {
                open.push(format!("{verb} {}", s(r, "path")));
            }
        }
    }
    open.sort();
    let types = endpoint_types(api);
    Some(json!({
        "id": s(api, "id"),
        "name": s(api, "name"),
        "endpoint_types": types,
        "private": types == ["PRIVATE"],
        "authorizer_count": authorizers,
        "method_count": methods,
        "unauthenticated_methods": open,
    }))
}

fn normalize_stage(api: &Value, stage: &Value) -> Value {
    // Stage-wide method settings live under the `*/*` key. Absent settings
    // are the documented defaults: logging OFF, cache data not encrypted.
    let all = stage
        .pointer("/methodSettings/*~1*")
        .cloned()
        .unwrap_or(Value::Null);
    let logging = all
        .get("loggingLevel")
        .and_then(|v| v.as_str())
        .unwrap_or("OFF");
    let cache_enabled = stage
        .get("cacheClusterEnabled")
        .and_then(as_bool)
        .unwrap_or(false);
    json!({
        "api_id": s(api, "id"),
        "api_name": s(api, "name"),
        "name": format!("{}/{}", s(api, "name"), s(stage, "stageName")),
        "stage_name": s(stage, "stageName"),
        "execution_logging_level": logging,
        "execution_logging_enabled": matches!(logging, "INFO" | "ERROR"),
        "access_logging_enabled": stage.pointer("/accessLogSettings/destinationArn")
            .and_then(|v| v.as_str()).is_some_and(|d| !d.is_empty()),
        "tracing_enabled": stage.get("tracingEnabled").and_then(as_bool).unwrap_or(false),
        "web_acl_arn": s(stage, "webAclArn"),
        "waf_enabled": !s(stage, "webAclArn").is_empty(),
        "client_certificate_id": s(stage, "clientCertificateId"),
        "cache_cluster_enabled": cache_enabled,
        "cache_data_encrypted": all.get("cacheDataEncrypted").and_then(as_bool).unwrap_or(false),
    })
}

fn normalize_domain_name(d: &Value) -> Value {
    json!({
        "name": s(d, "domainName"),
        // `TLS_1_0` or `TLS_1_2`, or one of the enhanced `SecurityPolicy_*`
        // policies.
        "security_policy": s(d, "securityPolicy"),
        "endpoint_types": endpoint_types(d),
    })
}

fn normalize_v2_api(api: &Value, routes: &[Value]) -> Value {
    let mut open: Vec<&str> = routes
        .iter()
        .filter(|r| !s(r, "routeKey").starts_with("OPTIONS "))
        // `authorizationType` absent means NONE (API reference default).
        .filter(|r| {
            r.get("authorizationType")
                .and_then(|v| v.as_str())
                .unwrap_or("NONE")
                == "NONE"
        })
        .map(|r| s(r, "routeKey"))
        .collect();
    open.sort();
    json!({
        "id": s(api, "apiId"),
        "name": s(api, "name"),
        "protocol_type": s(api, "protocolType"),
        "route_count": routes.len(),
        "unauthenticated_routes": open,
    })
}

fn normalize_v2_stage(api: &Value, stage: &Value) -> Value {
    json!({
        "api_id": s(api, "apiId"),
        "api_name": s(api, "name"),
        "protocol_type": s(api, "protocolType"),
        "name": format!("{}/{}", s(api, "name"), s(stage, "stageName")),
        "stage_name": s(stage, "stageName"),
        "access_logging_enabled": stage.pointer("/accessLogSettings/destinationArn")
            .and_then(|v| v.as_str()).is_some_and(|d| !d.is_empty()),
    })
}

impl AwsProvider {
    async fn apigw_get(
        &self,
        service: &Service,
        path: &str,
        query: &[(String, String)],
    ) -> Result<Value, ProviderError> {
        let mut headers = BTreeMap::new();
        headers.insert("accept".to_string(), "application/json".to_string());
        let what = format!("{} GET {path}", service.env_id);
        let text = self
            .signed_call(service, "GET", path, query, headers, Vec::new(), &what)
            .await?;
        serde_json::from_str(&text)
            .map_err(|e| ProviderError::Api(format!("{what}: invalid JSON: {e}")))
    }

    /// Every item of a v1 collection, following `position`.
    async fn apigw_v1_list(&self, path: &str) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut position: Option<String> = None;
        loop {
            let mut query = vec![("limit".to_string(), "500".to_string())];
            if let Some(p) = &position {
                query.push(("position".to_string(), p.clone()));
            }
            let page = self.apigw_get(&APIGATEWAY, path, &query).await?;
            out.extend(v1_items(&page));
            position = page
                .get("position")
                .and_then(|v| v.as_str())
                .filter(|p| !p.is_empty())
                .map(String::from);
            if position.is_none() {
                return Ok(out);
            }
        }
    }

    /// Every item of a v2 collection, following `nextToken`.
    async fn apigw_v2_list(&self, path: &str) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("maxResults".to_string(), "500".to_string())];
            if let Some(t) = &token {
                query.push(("nextToken".to_string(), t.clone()));
            }
            let page = self.apigw_get(&APIGATEWAYV2, path, &query).await?;
            if let Some(items) = page.get("items").and_then(|v| v.as_array()) {
                out.extend(items.iter().cloned());
            }
            token = page
                .get("nextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn rest_apis(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("apigateway.rest_apis", || async move {
            self.apigw_v1_list("/restapis").await
        })
        .await
    }

    async fn v2_apis(&self) -> Result<Arc<Vec<Value>>, ProviderError> {
        self.memoized("apigatewayv2.apis", || async move {
            self.apigw_v2_list("/v2/apis").await
        })
        .await
    }

    async fn gather_rest_apis(&self) -> Result<Vec<Value>, ProviderError> {
        let apis = self.rest_apis().await?;
        let rows = self
            .fan_out(apis.iter().cloned().collect(), |api: Value| async move {
                let api = &api;
                let id = s(api, "id");
                let authorizers = self
                    .apigw_v1_list(&format!("/restapis/{id}/authorizers"))
                    .await?;
                let mut resources = Vec::new();
                let mut position: Option<String> = None;
                loop {
                    let mut query = vec![
                        ("embed".to_string(), "methods".to_string()),
                        ("limit".to_string(), "500".to_string()),
                    ];
                    if let Some(p) = &position {
                        query.push(("position".to_string(), p.clone()));
                    }
                    let page = self
                        .apigw_get(&APIGATEWAY, &format!("/restapis/{id}/resources"), &query)
                        .await?;
                    resources.extend(v1_items(&page));
                    position = page
                        .get("position")
                        .and_then(|v| v.as_str())
                        .filter(|p| !p.is_empty())
                        .map(String::from);
                    if position.is_none() {
                        break;
                    }
                }
                let row = normalize_rest_api(api, authorizers.len(), &resources);
                if row.is_none() {
                    tracing::warn!(
                        api = id,
                        "AWS: API Gateway method without authorizationType; not scored"
                    );
                }
                Ok::<_, ProviderError>(row)
            })
            .await?;
        Ok(rows.into_iter().flatten().collect())
    }

    async fn gather_rest_api_stages(&self) -> Result<Vec<Value>, ProviderError> {
        let apis = self.rest_apis().await?;
        let per_api = self
            .fan_out(apis.iter().cloned().collect(), |api: Value| async move {
                let api = &api;
                let page = self
                    .apigw_get(
                        &APIGATEWAY,
                        &format!("/restapis/{}/stages", s(api, "id")),
                        &[],
                    )
                    .await?;
                Ok::<_, ProviderError>(
                    v1_items(&page)
                        .iter()
                        .map(|st| normalize_stage(api, st))
                        .collect::<Vec<Value>>(),
                )
            })
            .await?;
        Ok(per_api.into_iter().flatten().collect())
    }

    async fn gather_domain_names(&self) -> Result<Vec<Value>, ProviderError> {
        Ok(self
            .apigw_v1_list("/domainnames")
            .await?
            .iter()
            .map(normalize_domain_name)
            .collect())
    }

    async fn gather_v2_apis(&self) -> Result<Vec<Value>, ProviderError> {
        let apis = self.v2_apis().await?;
        self.fan_out(apis.iter().cloned().collect(), |api: Value| async move {
            let api = &api;
            let routes = self
                .apigw_v2_list(&format!("/v2/apis/{}/routes", s(api, "apiId")))
                .await?;
            Ok(normalize_v2_api(api, &routes))
        })
        .await
    }

    async fn gather_v2_stages(&self) -> Result<Vec<Value>, ProviderError> {
        let apis = self.v2_apis().await?;
        let per_api = self
            .fan_out(apis.iter().cloned().collect(), |api: Value| async move {
                let api = &api;
                let stages = self
                    .apigw_v2_list(&format!("/v2/apis/{}/stages", s(api, "apiId")))
                    .await?;
                Ok::<_, ProviderError>(
                    stages
                        .iter()
                        .map(|st| normalize_v2_stage(api, st))
                        .collect::<Vec<Value>>(),
                )
            })
            .await?;
        Ok(per_api.into_iter().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `GetStages` / `GetResources` / `GetDomainNames` shapes from
    /// <https://docs.aws.amazon.com/apigateway/latest/api/API_Stage.html>,
    /// <https://docs.aws.amazon.com/apigateway/latest/api/API_GetResources.html> and
    /// <https://docs.aws.amazon.com/apigateway/latest/api/API_DomainName.html>.
    #[test]
    fn normalizes_rest_apis_stages_and_domains() {
        let api = json!({ "id": "fugvjdxtri", "name": "PetStore",
                          "endpointConfiguration": { "types": ["REGIONAL"] } });
        let resources = v1_items(&json!({ "item": [
            { "id": "3kzxbg5sa2", "path": "/", "resourceMethods": {
                "GET": { "httpMethod": "GET", "authorizationType": "NONE", "apiKeyRequired": false } } },
            { "id": "6sxz2j", "path": "/pets", "resourceMethods": {
                "POST": { "httpMethod": "POST", "authorizationType": "AWS_IAM" },
                "OPTIONS": { "httpMethod": "OPTIONS", "authorizationType": "NONE" } } },
            { "id": "leaf", "path": "/health" }
        ]}));
        let n = normalize_rest_api(&api, 0, &resources).unwrap();
        assert_eq!(n["method_count"], json!(2));
        assert_eq!(n["unauthenticated_methods"], json!(["GET /"]));
        assert_eq!(n["private"], json!(false));
        // A method listed without its authorization type is not guessed.
        let partial = vec![json!({ "path": "/", "resourceMethods": { "GET": {} } })];
        assert!(normalize_rest_api(&api, 1, &partial).is_none());

        // HAL form, single item.
        let hal = v1_items(&json!({ "_embedded": { "item": { "stageName": "prod" } } }));
        assert_eq!(hal.len(), 1);

        let stage = normalize_stage(
            &api,
            &json!({
                "stageName": "prod",
                "deploymentId": "abc123",
                "methodSettings": { "*/*": { "loggingLevel": "INFO", "metricsEnabled": true,
                                              "cachingEnabled": true, "cacheDataEncrypted": false } },
                "accessLogSettings": { "destinationArn": "arn:aws:logs:us-east-1:123456789012:log-group:apigw", "format": "$context.requestId" },
                "tracingEnabled": true,
                "cacheClusterEnabled": true,
                "webAclArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/a/b"
            }),
        );
        assert_eq!(stage["execution_logging_enabled"], json!(true));
        assert_eq!(stage["access_logging_enabled"], json!(true));
        assert_eq!(stage["tracing_enabled"], json!(true));
        assert_eq!(stage["waf_enabled"], json!(true));
        assert_eq!(stage["cache_cluster_enabled"], json!(true));
        assert_eq!(stage["cache_data_encrypted"], json!(false));
        assert_eq!(stage["client_certificate_id"], json!(""));

        let bare = normalize_stage(&api, &json!({ "stageName": "dev" }));
        assert_eq!(bare["execution_logging_level"], json!("OFF"));
        assert_eq!(bare["access_logging_enabled"], json!(false));

        let d = normalize_domain_name(&json!({ "domainName": "api.example.com",
            "securityPolicy": "TLS_1_0", "endpointConfiguration": { "types": ["EDGE"] } }));
        assert_eq!(d["security_policy"], json!("TLS_1_0"));
    }

    /// `GetRoutes` / `GetStages` shapes from
    /// <https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid-routes.html>.
    #[test]
    fn normalizes_v2_apis_and_stages() {
        let api = json!({ "apiId": "a1b2c3", "name": "http", "protocolType": "HTTP" });
        let routes = vec![
            json!({ "routeId": "r1", "routeKey": "GET /pets", "authorizationType": "JWT" }),
            json!({ "routeId": "r2", "routeKey": "POST /pets" }),
            json!({ "routeId": "r3", "routeKey": "OPTIONS /pets", "authorizationType": "NONE" }),
        ];
        let n = normalize_v2_api(&api, &routes);
        assert_eq!(n["unauthenticated_routes"], json!(["POST /pets"]));
        let st = normalize_v2_stage(&api, &json!({ "stageName": "$default" }));
        assert_eq!(st["access_logging_enabled"], json!(false));
    }
}
