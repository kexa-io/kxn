//! Amazon Cognito: user pools and their app clients (`cognito-idp`), and
//! identity pools (`cognito-identity`), both through their JSON APIs.

use futures::stream::{self, StreamExt};

use super::prelude::*;

pub(super) const OBJECTS: &[AwsObject] = &[
    AwsObject::native("cognito_identity_pool", |p, _| {
        Box::pin(p.gather_identity_pools())
    }),
    AwsObject::native("cognito_user_pool", |p, _| Box::pin(p.gather_user_pools())),
    AwsObject::native("cognito_user_pool_client", |p, _| {
        Box::pin(p.gather_user_pool_clients())
    }),
];

const COGNITO_IDP: Service = Service {
    env_id: "COGNITO_IDENTITY_PROVIDER",
    signing_name: "cognito-idp",
    host: Host::Regional("cognito-idp"),
};

const COGNITO_IDENTITY: Service = Service {
    env_id: "COGNITO_IDENTITY",
    signing_name: "cognito-identity",
    host: Host::Regional("cognito-identity"),
};

/// One `cognito_user_pool` from `DescribeUserPool`'s `UserPool`, or `None`
/// when the pool has no password policy in the answer (every pool has one, so
/// its absence means the answer is not the one expected).
fn user_pool_object(pool: &Value) -> Option<Value> {
    let id = pool.get("Id")?.as_str()?;
    let pw = pool.pointer("/Policies/PasswordPolicy")?;
    let mut obj = Map::new();
    obj.insert("id".into(), json!(id));
    obj.insert(
        "name".into(),
        pool.get("Name").cloned().unwrap_or(Value::Null),
    );
    obj.insert(
        "arn".into(),
        pool.get("Arn").cloned().unwrap_or(Value::Null),
    );
    // MfaConfiguration defaults to OFF.
    obj.insert(
        "mfa_configuration".into(),
        json!(pool
            .get("MfaConfiguration")
            .and_then(|v| v.as_str())
            .unwrap_or("OFF")),
    );
    obj.insert(
        "deletion_protection".into(),
        json!(pool.get("DeletionProtection").and_then(|v| v.as_str()) == Some("ACTIVE")),
    );
    // Threat protection (formerly advanced security): no add-on means OFF.
    obj.insert(
        "advanced_security_mode".into(),
        json!(pool
            .pointer("/UserPoolAddOns/AdvancedSecurityMode")
            .and_then(|v| v.as_str())
            .unwrap_or("OFF")),
    );
    // `AllowAdminCreateUserOnly` defaults to false: users may sign themselves
    // up unless it is set.
    obj.insert(
        "self_signup_enabled".into(),
        json!(!pool
            .pointer("/AdminCreateUserConfig/AllowAdminCreateUserOnly")
            .and_then(as_bool)
            .unwrap_or(false)),
    );
    obj.insert(
        "password_minimum_length".into(),
        json!(as_u64(pw.get("MinimumLength")?)?),
    );
    for (aws, ours) in [
        ("RequireUppercase", "password_require_uppercase"),
        ("RequireLowercase", "password_require_lowercase"),
        ("RequireNumbers", "password_require_numbers"),
        ("RequireSymbols", "password_require_symbols"),
    ] {
        obj.insert(
            ours.into(),
            json!(pw.get(aws).and_then(as_bool).unwrap_or(false)),
        );
    }
    // Seven days when unset, per the PasswordPolicyType reference.
    obj.insert(
        "temporary_password_validity_days".into(),
        json!(pw
            .get("TemporaryPasswordValidityDays")
            .and_then(as_u64)
            .unwrap_or(7)),
    );
    Some(Value::Object(obj))
}

/// One `cognito_user_pool_client` from `DescribeUserPoolClient`.
fn user_pool_client_object(client: &Value) -> Option<Value> {
    let id = client.get("ClientId")?.as_str()?;
    let flows: Vec<&str> = client
        .get("ExplicitAuthFlows")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let oauth: Vec<&str> = client
        .get("AllowedOAuthFlows")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    Some(json!({
        "id": id,
        "name": client.get("ClientName").cloned().unwrap_or(Value::Null),
        "user_pool_id": client.get("UserPoolId").cloned().unwrap_or(Value::Null),
        // LEGACY is what a client created before the setting existed has.
        "prevent_user_existence_errors":
            client.get("PreventUserExistenceErrors").and_then(|v| v.as_str()) == Some("ENABLED"),
        // Token revocation is on by default for new clients; the field is
        // returned either way.
        "token_revocation_enabled":
            client.get("EnableTokenRevocation").and_then(as_bool).unwrap_or(false),
        "allows_user_password_auth": flows.iter().any(|f| *f == "ALLOW_USER_PASSWORD_AUTH" || *f == "USER_PASSWORD_AUTH"),
        "allows_implicit_oauth_flow": oauth.contains(&"implicit"),
    }))
}

fn identity_pool_object(pool: &Value) -> Option<Value> {
    Some(json!({
        "id": pool.get("IdentityPoolId")?.as_str()?,
        "name": pool.get("IdentityPoolName").cloned().unwrap_or(Value::Null),
        "allow_unauthenticated_identities":
            as_bool(pool.get("AllowUnauthenticatedIdentities")?)?,
        "allow_classic_flow": pool.get("AllowClassicFlow").and_then(as_bool).unwrap_or(false),
    }))
}

impl AwsProvider {
    async fn cognito_idp(&self, operation: &str, body: Value) -> Result<Value, ProviderError> {
        self.json_call(
            &COGNITO_IDP,
            "1.1",
            &format!("AWSCognitoIdentityProviderService.{operation}"),
            &body,
        )
        .await
    }

    /// Every page of a Cognito list (`NextToken`).
    async fn cognito_pages(
        &self,
        service: &Service,
        target: &str,
        base: Value,
        list_key: &str,
    ) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let mut body = base.clone();
            if let Some(t) = &token {
                body["NextToken"] = json!(t);
            }
            let page = self.json_call(service, "1.1", target, &body).await?;
            out.extend(
                page.get(list_key)
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default(),
            );
            token = page
                .get("NextToken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
                .map(String::from);
            if token.is_none() {
                return Ok(out);
            }
        }
    }

    async fn user_pool_ids(&self) -> Result<Arc<Vec<String>>, ProviderError> {
        self.memoized("cognito.user_pool_ids", || async {
            let pools = self
                .cognito_pages(
                    &COGNITO_IDP,
                    "AWSCognitoIdentityProviderService.ListUserPools",
                    json!({ "MaxResults": 60 }),
                    "UserPools",
                )
                .await?;
            Ok(pools
                .iter()
                .filter_map(|p| p.get("Id").and_then(|v| v.as_str()).map(String::from))
                .collect::<Vec<String>>())
        })
        .await
    }

    /// Run `describe` for each item, dropping the ones that vanished
    /// (`ResourceNotFoundException`) and failing on any other error.
    async fn describe_each<F, Fut>(
        &self,
        items: Vec<Value>,
        describe: F,
    ) -> Result<Vec<Value>, ProviderError>
    where
        F: Fn(Value) -> Fut,
        Fut: std::future::Future<Output = Result<Option<Value>, ProviderError>>,
    {
        let results: Vec<Result<Option<Value>, ProviderError>> = stream::iter(items)
            .map(describe)
            .buffer_unordered(self.concurrency)
            .collect()
            .await;
        let mut out = Vec::new();
        for r in results {
            match r {
                Ok(v) => out.extend(v),
                Err(ProviderError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    async fn gather_user_pools(&self) -> Result<Vec<Value>, ProviderError> {
        let ids = self.user_pool_ids().await?;
        self.describe_each(ids.iter().map(|i| json!(i)).collect(), |id| async move {
            let d = self
                .cognito_idp("DescribeUserPool", json!({ "UserPoolId": id }))
                .await?;
            let obj = d.get("UserPool").and_then(user_pool_object);
            if obj.is_none() {
                tracing::warn!(pool = %id, "AWS: user pool without a password policy; skipped");
            }
            Ok(obj)
        })
        .await
    }

    async fn gather_user_pool_clients(&self) -> Result<Vec<Value>, ProviderError> {
        let ids = self.user_pool_ids().await?;
        let mut clients = Vec::new();
        for id in ids.iter() {
            for c in self
                .cognito_pages(
                    &COGNITO_IDP,
                    "AWSCognitoIdentityProviderService.ListUserPoolClients",
                    json!({ "UserPoolId": id, "MaxResults": 60 }),
                    "UserPoolClients",
                )
                .await?
            {
                clients.push(c);
            }
        }
        self.describe_each(clients, |c| async move {
            let d = self
                .cognito_idp(
                    "DescribeUserPoolClient",
                    json!({ "UserPoolId": c["UserPoolId"], "ClientId": c["ClientId"] }),
                )
                .await?;
            Ok(d.get("UserPoolClient").and_then(user_pool_client_object))
        })
        .await
    }

    async fn gather_identity_pools(&self) -> Result<Vec<Value>, ProviderError> {
        let pools = self
            .cognito_pages(
                &COGNITO_IDENTITY,
                "AWSCognitoIdentityService.ListIdentityPools",
                json!({ "MaxResults": 60 }),
                "IdentityPools",
            )
            .await?;
        self.describe_each(pools, |p| async move {
            let d = self
                .json_call(
                    &COGNITO_IDENTITY,
                    "1.1",
                    "AWSCognitoIdentityService.DescribeIdentityPool",
                    &json!({ "IdentityPoolId": p["IdentityPoolId"] }),
                )
                .await?;
            Ok(identity_pool_object(&d))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `UserPool` shaped as the DescribeUserPool API reference documents it
    /// (https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_DescribeUserPool.html).
    #[test]
    fn reads_a_user_pool() {
        let pool = json!({
            "Id": "us-east-1_EXAMPLE",
            "Name": "my-user-pool",
            "Arn": "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_EXAMPLE",
            "Policies": { "PasswordPolicy": {
                "MinimumLength": 8, "RequireUppercase": true, "RequireLowercase": true,
                "RequireNumbers": true, "RequireSymbols": false,
                "TemporaryPasswordValidityDays": 7 } },
            "DeletionProtection": "ACTIVE",
            "MfaConfiguration": "OPTIONAL",
            "UserPoolAddOns": { "AdvancedSecurityMode": "ENFORCED" },
            "AdminCreateUserConfig": { "AllowAdminCreateUserOnly": true }
        });
        let p = user_pool_object(&pool).unwrap();
        assert_eq!(p["mfa_configuration"], json!("OPTIONAL"));
        assert_eq!(p["deletion_protection"], json!(true));
        assert_eq!(p["advanced_security_mode"], json!("ENFORCED"));
        assert_eq!(p["self_signup_enabled"], json!(false));
        assert_eq!(p["password_minimum_length"], json!(8));
        assert_eq!(p["password_require_symbols"], json!(false));

        // Defaults when the optional blocks are absent.
        let bare = json!({ "Id": "us-east-1_B", "Policies": { "PasswordPolicy": { "MinimumLength": 6 } } });
        let p = user_pool_object(&bare).unwrap();
        assert_eq!(p["mfa_configuration"], json!("OFF"));
        assert_eq!(p["advanced_security_mode"], json!("OFF"));
        assert_eq!(p["self_signup_enabled"], json!(true));
        assert_eq!(p["deletion_protection"], json!(false));
        assert_eq!(p["temporary_password_validity_days"], json!(7));

        assert!(user_pool_object(&json!({ "Id": "x" })).is_none());
    }

    #[test]
    fn reads_an_app_client_and_an_identity_pool() {
        let c = user_pool_client_object(&json!({
            "ClientId": "1example23456789", "ClientName": "app", "UserPoolId": "us-east-1_EXAMPLE",
            "ExplicitAuthFlows": ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
            "AllowedOAuthFlows": ["implicit", "code"],
            "PreventUserExistenceErrors": "LEGACY",
            "EnableTokenRevocation": true
        }))
        .unwrap();
        assert_eq!(c["allows_user_password_auth"], json!(true));
        assert_eq!(c["allows_implicit_oauth_flow"], json!(true));
        assert_eq!(c["prevent_user_existence_errors"], json!(false));
        assert_eq!(c["token_revocation_enabled"], json!(true));

        // DescribeIdentityPool example of the Cognito Identity API reference.
        let i = identity_pool_object(&json!({
            "IdentityPoolId": "us-east-1:177a950c-2c08-43f0-9983-28727EXAMPLE",
            "IdentityPoolName": "MyIdentityPool",
            "AllowUnauthenticatedIdentities": false
        }))
        .unwrap();
        assert_eq!(i["allow_unauthenticated_identities"], json!(false));
        assert!(identity_pool_object(&json!({ "IdentityPoolId": "x" })).is_none());
    }
}
